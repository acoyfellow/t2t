#![forbid(unsafe_code)]

use rune::tok::{self, motion, type_};
use rune::{AppSpec, Color, Cx, El, col, el, hex, row, spacer, text};

fn color(code: &str) -> Color {
    hex(code).expect("valid hex color")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallPhase {
    Standby,
    Listening,
    Speaking,
    Muted,
    SelfFix,
}

impl CallPhase {
    fn label(self) -> &'static str {
        match self {
            Self::Standby => "standby",
            Self::Listening => "listening",
            Self::Speaking => "speaking",
            Self::Muted => "muted",
            Self::SelfFix => "self-fix",
        }
    }

    fn dot_color(self) -> Color {
        match self {
            Self::Standby => color("#9baaba"),
            Self::Listening => color("#63d5a2"),
            Self::Speaking => color("#f6821f"),
            Self::Muted => color("#ff7d68"),
            Self::SelfFix => color("#71b8d8"),
        }
    }
}

struct State {
    phase: CallPhase,
    expanded: bool,
    ambient_latch_secs: u32,
    barge_in_ms: f32,
    heard_summary: String,
    tts_engine: &'static str,
    keel_chain_count: u32,
    workers_running: u32,
    workers_waiting: u32,
}

impl Default for State {
    fn default() -> Self {
        Self {
            phase: CallPhase::Listening,
            expanded: false,
            ambient_latch_secs: 45,
            barge_in_ms: 0.11,
            heard_summary: "i'm here.".to_string(),
            tts_engine: "aura-2",
            keel_chain_count: 6,
            workers_running: 3,
            workers_waiting: 1,
        }
    }
}

fn pill_button(
    key: &'static str,
    label_str: &'static str,
    fg: Color,
    bg: Color,
    on_press: impl Fn(&mut State) + 'static,
) -> El {
    el().key(key)
        .role("button")
        .label(label_str)
        .focusable(true)
        .px(12.0)
        .py(6.0)
        .radius(6.0)
        .fill(bg)
        .motion(motion::SNAPPY)
        .on_press(on_press)
        .child(text(label_str).font(type_::LABEL).color(fg))
}

fn metric_row(label_str: &str, value_str: String, accent: Color) -> El {
    row()
        .w_full()
        .items_center()
        .py(4.0)
        .child(text(label_str).font(type_::MONO_CAPTION).color(color("#9baaba")))
        .child(spacer())
        .child(text(value_str).font(type_::MONO_CAPTION).color(accent))
}

fn view(s: &State, _: &mut Cx<State>) -> El {
    let _ = tok::theme(true);
    let ink = color("#0b1118");
    let layer = color("#111a24");
    let layer2 = color("#182431");
    let fg = color("#f7f9fb");
    let muted = color("#9baaba");
    let orange = color("#f6821f");
    let green = color("#63d5a2");
    let blue = color("#71b8d8");
    let red = color("#ff7d68");

    let dot = el()
        .key("live-dot")
        .size(12.0, 12.0)
        .radius(6.0)
        .fill(s.phase.dot_color())
        .motion(motion::SNAPPY);

    let header = row()
        .w_full()
        .items_center()
        .gap(10.0)
        .child(dot)
        .child(text(format!("T2T · {}", s.phase.label().to_uppercase())).font(type_::SECTION).color(fg))
        .child(spacer())
        .child(pill_button(
            "toggle-expand",
            if s.expanded { "collapse" } else { "inspect" },
            blue,
            layer2,
            |st| st.expanded = !st.expanded,
        ));

    let hero = col()
        .w_full()
        .gap(6.0)
        .py(10.0)
        .child(text(s.heard_summary.clone()).font(type_::TITLE).color(fg))
        .child(
            text(format!(
                "{} working   {} waiting   tts {}",
                s.workers_running, s.workers_waiting, s.tts_engine
            ))
            .font(type_::MONO_CAPTION)
            .color(muted),
        );

    let controls = row()
        .w_full()
        .gap(8.0)
        .child(pill_button(
            "btn-mute",
            if s.phase == CallPhase::Muted { "unmute" } else { "mute" },
            if s.phase == CallPhase::Muted { green } else { red },
            layer2,
            |st| {
                st.phase = if st.phase == CallPhase::Muted {
                    CallPhase::Listening
                } else {
                    CallPhase::Muted
                };
            },
        ))
        .child(pill_button("btn-barge", "barge-in", orange, layer2, |st| {
            st.phase = CallPhase::Listening;
            st.barge_in_ms = 0.11;
            st.heard_summary = "interrupted cleanly.".to_string();
        }))
        .child(pill_button("btn-selffix", "self-fix", blue, layer2, |st| {
            st.phase = CallPhase::SelfFix;
            st.heard_summary = "verifying keel proof…".to_string();
        }));

    let mut card = col()
        .key("hud-card")
        .w_full()
        .padding(18.0)
        .gap(10.0)
        .radius(12.0)
        .fill(layer)
        .child(header)
        .child(hero)
        .child(controls);

    if s.expanded {
        let details = col()
            .key("hud-details")
            .w_full()
            .padding(12.0)
            .gap(4.0)
            .radius(8.0)
            .fill(layer2)
            .child(metric_row("audio pipe", "flux ws + aura-2".to_string(), green))
            .child(metric_row("barge-in", format!("{:.2} ms", s.barge_in_ms), orange))
            .child(metric_row("ambient latch", format!("{} s", s.ambient_latch_secs), blue))
            .child(metric_row("keel chain", format!("{} verified", s.keel_chain_count), green));
        card = card.child(details);
    }

    col()
        .w_full()
        .h_full()
        .center()
        .padding(20.0)
        .fill(ink)
        .child(card)
}

fn main() {
    rune::run(AppSpec::<State> {
        scenes: &[
            ("standby", |s| {
                s.phase = CallPhase::Standby;
                s.expanded = false;
                s.heard_summary = "say \"hey t2t\" to wake.".to_string();
            }),
            ("minimal", |s| {
                s.phase = CallPhase::Listening;
                s.expanded = false;
            }),
            ("active-call", |s| {
                s.phase = CallPhase::Speaking;
                s.expanded = true;
                s.heard_summary = "flux + aura-2 streaming live.".to_string();
            }),
            ("self-fix", |s| {
                s.phase = CallPhase::SelfFix;
                s.expanded = true;
                s.heard_summary = "keel ed25519 proof verified.".to_string();
            }),
            ("muted", |s| {
                s.phase = CallPhase::Muted;
                s.expanded = false;
                s.heard_summary = "microphone stopped.".to_string();
            }),
        ],
        ..AppSpec::new("t2t · Living Instrument", (460.0, 340.0), State::default, view)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn mute_barge_in_and_expand_drive_state_cleanly() {
        let env = Env { system_dark: true, scale: 2.0 };
        let mut rt = Runtime::new(State::default(), view, (460.0, 340.0), env);
        rt.frame(0.0);

        let (mx, my) = rt.find("btn-mute").unwrap();
        rt.pointer_down(mx, my);
        rt.pointer_up(mx, my);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.phase == CallPhase::Muted);

        let (bx, by) = rt.find("btn-barge").unwrap();
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.phase == CallPhase::Listening);

        let (ex, ey) = rt.find("toggle-expand").unwrap();
        rt.pointer_down(ex, ey);
        rt.pointer_up(ex, ey);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.expanded);
        assert!(rt.find("hud-details").is_some());
    }
}
