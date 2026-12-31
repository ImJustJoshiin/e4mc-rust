//! e4mc for Horizon: Open to LAN, and anyone, anywhere, can join your world through a public
//! `*.e4mc.link` address, from any Minecraft client.
//!
//! A port of e4mc by skyevg (MIT, https://github.com/vgskye/e4mc-minecraft-architectury) to
//! Horizon's typed mod API. It talks to the same e4mc relays, so players join exactly as they
//! do with the Fabric mod.
//!
//! - Open your world to LAN (Esc → Open to LAN): within a few seconds the address appears in
//!   chat. Click it to copy it.
//! - `/e4mc stop` closes the address (players who joined through it are disconnected);
//!   `/e4mc start` opens it again; `/e4mc copy` copies it; `/e4mc status` says what it's doing.
//! - `/e4mc start <port>` shares a specific port, if the LAN world isn't found by itself.

mod https;
mod lan;
mod quic_crypto;
mod relay;
mod sigalg;
mod tls13;

use mod_api::text::{TextClick, TextHover, TextStyle};
use mod_api::{
    ClientHost, ClientTickPostEvent, CommandEvent, Flow, Hooks, RegisterClientCommandsEvent,
    Registrar, RegistrationContext, SettingSpec, Text,
};
use relay::{Event, Session};
use std::sync::Mutex;

const MOD_ID: &str = "e4mc";
const KEY_AUTO: &str = "auto_share";
const KEY_HIDE: &str = "hide_domain";
/// The chat line that holds the address, replaced in place as it changes.
const LINE: &str = "e4mc";

#[derive(Default)]
struct State {
    watcher: Option<lan::Watcher>,
    session: Option<Session>,
    domain: Option<String>,
    /// The player stopped sharing: don't reopen until the world is closed to LAN or they ask.
    stopped_by_player: bool,
    /// A port the player gave with `/e4mc start <port>`.
    manual_port: Option<u16>,
}

impl State {
    /// The port being shared.
    fn active_port(&self) -> Option<u16> {
        self.session.as_ref().map(|s| s.port)
    }

    fn stop_session(&mut self) -> bool {
        self.domain = None;
        match self.session.take() {
            Some(session) => {
                session.stop();
                true
            }
            None => false,
        }
    }

    /// Starts sharing `port`: the session asks e4mc's broker for the nearest relay, then
    /// connects to it.
    fn begin(&mut self, _host: &mut dyn ClientHost, port: u16) -> bool {
        self.stop_session();
        self.session = Some(Session::start(port));
        true
    }
}

#[derive(Default)]
pub struct E4mc {
    state: Mutex<State>,
}

fn setting(host: &dyn ClientHost, key: &str, default: bool) -> bool {
    match host.setting(MOD_ID, key).as_deref() {
        Some("true") => true,
        Some("false") => false,
        _ => default,
    }
}

fn styled(text: &str, color: &str) -> Text {
    let mut style = TextStyle::default();
    style.color = Some(color.into());
    Text::literal(text).with_style(style)
}

fn say(host: &mut dyn ClientHost, line: Text) {
    let _ = host.chat_line(Text::literal("[e4mc] ").append(line));
}

fn say_tagged(host: &mut dyn ClientHost, line: Text) {
    let _ = host.chat_line_tagged(LINE, Text::literal("[e4mc] ").append(line));
}

fn domain_line(host: &dyn ClientHost, domain: &str) -> Text {
    let hide = setting(host, KEY_HIDE, false);
    let mut style = TextStyle::default();
    style.color = Some("green".into());
    style.click = Some(TextClick::CopyToClipboard(domain.to_owned()));
    // Built this way so that Horizon's fit check doesn't take it for a `Text` literal, which would
    // tie the mod to one Nightly.
    style.hover = Some(Box::new(Text::literal("Click to copy"))).map(TextHover::Text);
    let shown = if hide { "[hidden, click to copy]" } else { domain };
    let mut stop = TextStyle::default();
    stop.color = Some("gray".into());
    stop.click = Some(TextClick::RunCommand("/e4mc stop".into()));
    Text::literal("Your world is open at ")
        .append(Text::literal(shown).with_style(style))
        .append(Text::literal(" [stop]").with_style(stop))
}

#[mod_api::horizon_mod]
impl Hooks for E4mc {
    fn register(&self, reg: &mut dyn Registrar, _cx: &RegistrationContext) {
        let mut auto = SettingSpec::toggle(KEY_AUTO, "e4mc.auto_share", true);
        auto.tooltip = Some("e4mc.auto_share.tooltip".into());
        let _ = reg.register_setting(auto);
        let mut hide = SettingSpec::toggle(KEY_HIDE, "e4mc.hide_domain", false);
        hide.tooltip = Some("e4mc.hide_domain.tooltip".into());
        let _ = reg.register_setting(hide);
    }

    fn register_client_commands(
        &self,
        _: &mut dyn ClientHost,
        event: &mut RegisterClientCommandsEvent<'_>,
    ) {
        for usage in [
            "e4mc",
            "e4mc start",
            "e4mc start <port:integer>",
            "e4mc stop",
            "e4mc copy",
            "e4mc status",
        ] {
            event.commands.push(mod_api::Command::new(usage));
        }
    }

    fn command(&self, host: &mut dyn ClientHost, event: &mut CommandEvent<'_>) -> Flow {
        let text = event.command.trim().to_owned();
        let mut words = text.split_whitespace();
        if words.next() != Some("e4mc") {
            return Flow::Continue;
        }
        let action = words.next().unwrap_or("status");
        let arg = words.next();
        let hosting = host
            .client_session()
            .client_server()
            .is_some_and(|server| server.integrated_local);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match action {
            "stop" => {
                state.stopped_by_player = true;
                state.manual_port = None;
                if state.stop_session() {
                    host.chat_remove_tagged(LINE);
                    say(host, styled("Closed your world's e4mc address.", "gray"));
                } else {
                    say(host, styled("e4mc isn't sharing anything.", "gray"));
                }
            }
            "start" => {
                if !hosting {
                    say(host, styled("Open one of your own worlds first.", "red"));
                    return Flow::Cancel;
                }
                state.stopped_by_player = false;
                match arg.map(str::parse::<u16>) {
                    Some(Ok(port)) if port != 0 => {
                        state.manual_port = Some(port);
                        if state.begin(host, port) {
                            say(host, styled(&format!("Sharing port {port}..."), "gray"));
                        }
                    }
                    Some(_) => say(host, styled("Usage: /e4mc start [port]", "red")),
                    None => {
                        let port = state.watcher.as_ref().and_then(lan::Watcher::port);
                        match port {
                            Some(port) => {
                                if state.begin(host, port) {
                                    say(host, styled("Getting an address...", "gray"));
                                }
                            }
                            None => say(
                                host,
                                styled(
                                    "Your world isn't open to LAN yet: Esc → Open to LAN (or /e4mc start <port>).",
                                    "yellow",
                                ),
                            ),
                        }
                    }
                }
            }
            "copy" => match state.domain.clone() {
                Some(domain) => {
                    if host.set_clipboard_text(&domain) {
                        say(host, styled("Address copied.", "gray"));
                    }
                }
                None => say(host, styled("No address yet.", "gray")),
            },
            _ => {
                let line = match (&state.session, &state.domain) {
                    (Some(_), Some(domain)) => domain_line(&*host, domain),
                    (Some(s), None) => styled(&format!("Connecting to the relay for port {}...", s.port), "gray"),
                    (None, _) if !hosting => styled("Not hosting a world.", "gray"),
                    (None, _) => styled("Not sharing. Open to LAN, or /e4mc start.", "gray"),
                };
                say(host, line);
            }
        }
        Flow::Cancel
    }

    fn client_tick_post(&self, host: &mut dyn ClientHost, _: &mut ClientTickPostEvent) {
        let hosting = host
            .client_session()
            .client_server()
            .is_some_and(|server| server.integrated_local);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !hosting {
            // Left the world (or joined someone else's): close everything, free port 4445.
            if state.watcher.is_some() || state.session.is_some() {
                state.stop_session();
                state.watcher = None;
                state.stopped_by_player = false;
                state.manual_port = None;
            }
            return;
        }
        if state.watcher.is_none() {
            state.watcher = Some(lan::Watcher::start());
        }
        let lan_port = state.watcher.as_ref().and_then(lan::Watcher::port);

        if state.manual_port.is_none() {
            match (lan_port, state.active_port()) {
                // Closed to LAN (or the world stopped announcing): close the address too.
                (None, Some(_)) => {
                    state.stop_session();
                    state.stopped_by_player = false;
                    host.chat_remove_tagged(LINE);
                    say(host, styled("Your world is no longer open: e4mc address closed.", "gray"));
                }
                (None, None) => state.stopped_by_player = false,
                // Reopened on another port.
                (Some(port), Some(current)) if port != current => {
                    state.begin(host, port);
                }
                (Some(port), None) if !state.stopped_by_player && setting(&*host, KEY_AUTO, true) => {
                    if state.begin(host, port) {
                        say_tagged(host, styled("Getting a public address for your world...", "gray"));
                    }
                }
                _ => {}
            }
        }

        let events = state.session.as_ref().map(Session::drain).unwrap_or_default();
        for event in events {
            match event {
                Event::Domain(domain) => {
                    let line = domain_line(&*host, &domain);
                    say_tagged(host, line);
                    state.domain = Some(domain);
                }
                Event::Broadcast(message) => say(host, Text::literal(message)),
                Event::Failed(why) => {
                    state.session = None;
                    state.domain = None;
                    state.stopped_by_player = true;
                    host.chat_remove_tagged(LINE);
                    say(
                        host,
                        styled(&format!("Couldn't open an address: {why}. Try /e4mc start."), "red"),
                    );
                }
                Event::Stopped => {
                    state.session = None;
                    state.domain = None;
                }
            }
        }
    }
}
