use super::*;
use gpui::component::{
    button::Button,
    h_flex,
    input::{Input, InputEvent, InputState},
};
use termirust_terminal::Hit;

pub(super) struct Search {
    input: Entity<InputState>,
    hits: Vec<Hit>,
    current: usize,
    worker: Option<Task<()>>,
    delay: Duration,
    dirty: bool,
    _events: Subscription,
}

impl TerminalView {
    #[cfg(test)]
    pub fn search_count(&self) -> Option<(usize, usize)> {
        self.search.as_ref().map(|s| (s.current, s.hits.len()))
    }
    pub fn find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.search.is_none() {
            let input =
                cx.new(|cx| InputState::new(window, cx).placeholder(t(Msg::FindTerminal, cx)));
            let events = cx.subscribe(&input, |this, _, event, cx| match event {
                InputEvent::Change => this.refresh_search(true, cx),
                InputEvent::PressEnter { shift, .. } => this.step(*shift, cx),
                _ => {}
            });
            self.search = Some(Search {
                input,
                hits: vec![],
                current: 0,
                worker: None,
                delay: Duration::ZERO,
                dirty: false,
                _events: events,
            });
        }
        if let Some(s) = &self.search {
            s.input.read(cx).focus_handle(cx).focus(window, cx);
        }
        cx.notify();
    }
    pub(super) fn refresh_search(&mut self, changed: bool, cx: &mut Context<Self>) {
        let Some(s) = &mut self.search else { return };
        if changed {
            s.current = 0;
            s.hits.clear();
            s.worker = None;
        }
        if s.worker.is_some() {
            s.dirty = true;
            return;
        }
        s.dirty = false;
        let query = s.input.read(cx).value().to_string();
        if query.is_empty() {
            cx.notify();
            return;
        }
        let delay = s.delay.max(Duration::from_millis(80));
        let scan = self.session.search(query);
        s.worker = Some(cx.spawn(async move |this, cx| {
            if !changed {
                cx.background_executor().timer(delay).await;
            }
            let (hits, elapsed) = cx
                .background_spawn(async move {
                    let start = std::time::Instant::now();
                    (scan(), start.elapsed())
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                let Some(s) = &mut this.search else { return };
                s.worker = None;
                s.delay = elapsed.saturating_mul(4);
                s.current = s
                    .hits
                    .get(s.current)
                    .and_then(|old| hits.iter().position(|hit| hit == old))
                    .unwrap_or(0);
                s.hits = hits;
                if changed && let Some(hit) = s.hits.first() {
                    this.session.reveal(*hit);
                }
                if s.dirty {
                    this.refresh_search(false, cx);
                }
                cx.notify();
            });
        }));
    }
    fn step(&mut self, back: bool, cx: &mut Context<Self>) {
        if let Some(s) = &mut self.search
            && !s.hits.is_empty()
        {
            let n = s.hits.len();
            s.current = (s.current + if back { n - 1 } else { 1 }) % n;
            self.session.reveal(s.hits[s.current]);
            cx.notify();
        }
    }
    fn dismiss(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search = None;
        self.focus.focus(window, cx);
        cx.notify();
    }
    pub(super) fn highlights(
        &self,
        cols: usize,
        rows: usize,
        first: i64,
    ) -> Vec<(usize, usize, usize, bool)> {
        let mut result = vec![];
        if let Some(s) = &self.search {
            let offset = -first;
            for (i, h) in s.hits.iter().enumerate() {
                for y in h.start.0.max(-offset)..=h.end.0.min(rows as i64 - 1 - offset) {
                    let x = if y == h.start.0 { h.start.1 } else { 0 };
                    let end = if y == h.end.0 { h.end.1 + 1 } else { cols };
                    result.push((
                        (y + offset) as usize,
                        x,
                        end.saturating_sub(x),
                        i == s.current,
                    ));
                }
            }
        }
        result
    }
    pub(super) fn search_bar(&self, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        let s = self.search.as_ref()?;
        let count = s.hits.len();
        Some(
            h_flex()
                .id("terminal-search")
                .test_support()
                .absolute()
                .right_2()
                .top_2()
                .occlude()
                .bg(cx.theme().background)
                .p_1()
                .gap_1()
                .capture_key_down(cx.listener(|this, e: &KeyDownEvent, w, cx| {
                    if e.keystroke.key == "escape" {
                        this.dismiss(w, cx);
                        cx.stop_propagation();
                    }
                }))
                .child(div().w(px(180.)).child(Input::new(&s.input)))
                .child(format!(
                    "{} / {}{}",
                    if count == 0 { 0 } else { s.current + 1 },
                    count,
                    if count == termirust_terminal::SEARCH_LIMIT {
                        "+"
                    } else {
                        ""
                    }
                ))
                .child(
                    Button::new("prev-hit")
                        .label("↑")
                        .on_click(cx.listener(|this, _, _, cx| this.step(true, cx))),
                )
                .child(
                    Button::new("next-hit")
                        .label("↓")
                        .on_click(cx.listener(|this, _, _, cx| this.step(false, cx))),
                )
                .child(
                    Button::new("close-find")
                        .label("×")
                        .on_click(cx.listener(|this, _, w, cx| this.dismiss(w, cx))),
                ),
        )
    }
}
