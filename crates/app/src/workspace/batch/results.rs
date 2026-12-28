use super::*;
#[derive(Default)]
struct PartialOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    cut: bool,
}
struct Row {
    partial: Arc<std::sync::Mutex<PartialOutput>>,
    lines: Vec<usize>,

    id: HostId,
    name: String,
    state: Msg,
    status: Option<u32>,
    started: Option<Instant>,
    elapsed: Duration,
    output: String,
    cut: bool,
}
impl Row {
    fn finish_output(&mut self) {
        let partial =
            std::mem::take(&mut *self.partial.lock().expect("batch output lock poisoned"));
        self.output = clean(&partial.stdout);
        if !partial.stderr.is_empty() {
            if !self.output.is_empty() {
                self.output.push('\n');
            }
            self.output.push_str(&clean(&partial.stderr));
        }
        let end = self.output.floor_char_boundary(256 * 1024);
        self.cut = partial.cut || end < self.output.len();
        self.output.truncate(end);
        // Bound shaping work even when a remote command never emits a newline.
        let mut start = 0;
        for mut line in self.output.split_inclusive('\n') {
            while !line.is_empty() {
                self.lines.push(start);
                let len = line.floor_char_boundary(1024);
                start += len;
                line = &line[len..];
            }
        }
    }
    fn line(&self, index: usize) -> &str {
        let end = self
            .lines
            .get(index + 1)
            .copied()
            .unwrap_or(self.output.len());
        self.output[self.lines[index]..end].trim_end_matches('\n')
    }
    fn category(&self) -> Msg {
        if self.state == Msg::BatchWaiting {
            Msg::BatchWaiting
        } else if self.active() {
            Msg::BatchRunning
        } else if self.failed() {
            Msg::BatchFailed
        } else if self.status == Some(0) {
            Msg::BatchOk
        } else {
            Msg::BatchCancelled
        }
    }
    fn active(&self) -> bool {
        matches!(
            self.state,
            Msg::BatchWaiting | Msg::BatchConnecting | Msg::BatchRunning
        )
    }
    fn failed(&self) -> bool {
        matches!(
            self.state,
            Msg::BatchLogin | Msg::BatchFailed | Msg::BatchTimeout
        ) || self.status.is_some_and(|s| s != 0)
    }
}
pub(crate) struct Results {
    workspace: WeakEntity<Workspace>,
    label: SharedString,
    /// The command with its values filled in, so a retry runs exactly the same.
    command: String,
    seconds: u64,
    rows: Vec<Row>,
    filter: Msg,
    expanded: Option<usize>,
    workers: Vec<Task<()>>,
}
impl Results {
    pub(super) fn start(
        workspace: WeakEntity<Workspace>,
        label: SharedString,
        hosts: Vec<HostId>,
        seconds: u64,
        command: String,
        cx: &mut Context<Self>,
    ) -> Self {
        let rows: Vec<_> = hosts
            .iter()
            .filter_map(|&id| {
                let h = data(cx).host(id)?;
                Some(Row {
                    partial: Default::default(),
                    lines: vec![],
                    id,
                    name: h.name().to_owned(),
                    state: Msg::BatchWaiting,
                    status: None,
                    started: None,
                    elapsed: Duration::ZERO,
                    output: String::new(),
                    cut: false,
                })
            })
            .collect();
        let (send, queue) = async_channel::unbounded();
        for i in 0..rows.len() {
            let _ = send.try_send(i);
        }
        drop(send);
        let mut workers = Vec::new();
        for _ in 0..rows.len().min(8) {
            let queue = queue.clone();
            let command = command.clone();
            workers.push(cx.spawn(async move |this, cx| {
                while let Ok(i) = queue.recv().await {
                    let Ok((route, trusted, partial)) = this.update(cx, |this, cx| {
                        let row = &mut this.rows[i];
                        row.started = Some(Instant::now());
                        row.state = Msg::BatchConnecting;
                        cx.notify();
                        let d = data(cx);
                        let plan = if d.host(row.id).is_some_and(|h| h.protocol == Protocol::Ssh) {
                            route(d, row.id)
                        } else {
                            Err(Msg::BatchFailed)
                        };
                        (
                            plan,
                            Arc::new(Trusted::new(&d.known_hosts)),
                            row.partial.clone(),
                        )
                    }) else {
                        break;
                    };
                    let started = Instant::now();
                    let timer = cx.background_executor().timer(Duration::from_secs(seconds));
                    let work = async {
                        let mut route = route.map_err(|_| Msg::BatchFailed)?;
                        route.target.bulk = true;
                        if route
                            .target
                            .jumps
                            .iter()
                            .chain([&route.target.destination])
                            .any(|hop| hop.username.is_empty())
                        {
                            return Err(Msg::BatchLogin);
                        }
                        // No interactive answers, including keyboard-interactive password prompts.
                        let (ask, questions) = async_channel::unbounded();
                        drop(questions);
                        let asker = Arc::new(Asker::new(ask, trusted.clone(), Vec::new()));
                        let connection = termirust_ssh::connect(route.target, trusted, asker, None)
                            .await
                            .map_err(|error| {
                                use termirust_ssh::Error;
                                match error {
                                    Error::Timeout => Msg::BatchTimeout,
                                    Error::HostKeyRejected
                                    | Error::AuthFailed { .. }
                                    | Error::Cancelled
                                    | Error::WrongPassphrase
                                    | Error::AgentUnavailable => Msg::BatchLogin,
                                    _ => Msg::BatchFailed,
                                }
                            })?;
                        this.update(cx, |this, cx| {
                            this.rows[i].state = Msg::BatchRunning;
                            cx.notify();
                        })
                        .map_err(|_| Msg::BatchCancelled)?;
                        connection
                            .exec_capped(command.clone(), 256 * 1024, move |bytes, stderr, cut| {
                                let mut out = partial.lock().expect("batch output lock poisoned");
                                out.cut = cut;
                                if stderr {
                                    out.stderr.extend_from_slice(bytes)
                                } else {
                                    out.stdout.extend_from_slice(bytes)
                                }
                            })
                            .await
                            .map_err(|_| Msg::BatchFailed)
                    };
                    let result = futures_lite::future::or(work, async {
                        timer.await;
                        Err(Msg::BatchTimeout)
                    })
                    .await;
                    if this
                        .update(cx, |this, cx| {
                            let row = &mut this.rows[i];
                            row.elapsed = started.elapsed();
                            row.finish_output();
                            match result {
                                Err(msg) => row.state = msg,
                                Ok((out, _)) => {
                                    row.status = out.exit_status;

                                    row.state = if row.status.is_some() {
                                        Msg::BatchExit
                                    } else {
                                        Msg::BatchFailed
                                    };
                                }
                            }
                            if !this.rows.iter().any(Row::active) {
                                this.expanded = this.rows.iter().position(Row::failed);
                            }
                            cx.notify();
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            }));
        }
        workers.push(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                if !this
                    .update(cx, |this, cx| {
                        let active = this.rows.iter().any(Row::active);
                        if active {
                            cx.notify();
                        }
                        active
                    })
                    .unwrap_or(false)
                {
                    break;
                }
            }
        }));
        Self {
            workspace,
            label,
            command,
            seconds,
            rows,
            filter: Msg::BatchAll,
            expanded: None,
            workers,
        }
    }
    pub(crate) fn clear(&mut self) {
        self.workers.clear();
        self.command.clear();
        self.expanded = None;
        self.rows.clear();
    }
    pub(crate) fn title(&self) -> SharedString {
        self.label.clone()
    }
    fn cancel(&mut self) {
        self.workers.clear();
        for row in &mut self.rows {
            if row.active() {
                row.finish_output();
                if let Some(start) = row.started {
                    row.elapsed = start.elapsed();
                }
                row.state = Msg::BatchCancelled;
            }
        }
    }
}

fn clean(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let mut chars = s.chars().peekable();
    let mut line = 0;
    let mut column = 0;
    let mut out = String::new();
    while let Some(c) = chars.next() {
        let code = match c {
            '\x1b' => chars.next(),
            '\u{9b}' => Some('['),
            '\u{9d}' => Some(']'),
            '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => Some('P'),
            '\r' => {
                if !matches!(chars.peek(), None | Some('\n')) {
                    out.truncate(line);
                    column = 0;
                }
                continue;
            }
            '\n' => {
                out.push(c);
                line = out.len();
                column = 0;
                continue;
            }
            '\t' => {
                let spaces = 8 - column % 8;
                out.extend(std::iter::repeat_n(' ', spaces));
                column += spaces;
                continue;
            }
            _ => {
                if !c.is_control()
                    && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{2028}'|'\u{2029}')
                {
                    out.push(c);
                    column += 1;
                }
                continue;
            }
        };
        match code {
            Some('[') => {
                chars.find(|c| ('@'..='~').contains(c));
            }
            Some(']' | 'P' | 'X' | '^' | '_') => {
                let mut esc = false;
                for ch in chars.by_ref() {
                    if matches!(ch, '\x07' | '\u{9c}') || esc && ch == '\\' {
                        break;
                    }
                    esc = ch == '\x1b';
                }
            }
            Some(' '..='/') => {
                chars.find(|c| !(' '..='/').contains(c));
            }
            _ => {}
        }
    }
    out
}
#[core::prelude::v1::test]
fn snippet_clean_output() {
    assert_eq!(
        clean(b"a\tb\tc\r\nprogress\rfinal\r"),
        "a       b       c\nfinal"
    );
    assert_eq!(clean(b"\x1b[31mred\x1b[0m\x1b]52;c;bad\x07\x00"), "red");
    assert_eq!(clean("a\u{9b}2Jb\u{202e}c".as_bytes()), "abc");
}
impl Render for Results {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active = self.rows.iter().any(Row::active);
        let failed = self.rows.iter().any(Row::failed);
        let visible: Vec<_> = self
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                (self.filter == Msg::BatchAll || r.category() == self.filter).then_some(i)
            })
            .collect();
        let expanded = self
            .expanded
            .and_then(|i| visible.iter().position(|&id| id == i).map(|pos| (pos, i)));
        let count = expanded.map_or(0, |(_, i)| {
            self.rows[i].lines.len() + usize::from(self.rows[i].cut)
        });
        let font = px(f32::from(settings(cx).terminal_size.unwrap_or(14)));
        let height = px(30.).max(font + px(6.));
        let len = visible.len() + count;
        let rows = cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
            range
                .map(|mut pos| {
                    if let Some((at, id)) = expanded
                        && pos > at
                    {
                        if pos <= at + count {
                            let row = &this.rows[id];
                            if row.cut && pos == at + count {
                                return div()
                                    .h(height)
                                    .w_full()
                                    .px_3()
                                    .bg(cx.theme().muted)
                                    .text_color(cx.theme().danger)
                                    .child(t(Msg::BatchCut, cx))
                                    .into_any_element();
                            }
                            return div()
                                .h(height)
                                .w_full()
                                .px_3()
                                .text_size(font)
                                .id(("line", pos))
                                .overflow_x_scroll()
                                .whitespace_nowrap()
                                .font_family(crate::variables::terminal_family(cx))
                                .bg(cx.theme().muted)
                                .child(row.line(pos - at - 1).to_owned())
                                .into_any_element();
                        }
                        pos -= count;
                    }
                    let i = visible[pos];
                    let row = &this.rows[i];
                    let state = if row.status.is_some() {
                        row.category()
                    } else {
                        row.state
                    };
                    let color = if row.failed() {
                        cx.theme().danger
                    } else if row.status == Some(0) {
                        cx.theme().success
                    } else if row.active() {
                        cx.theme().primary
                    } else {
                        cx.theme().muted_foreground
                    };
                    let elapsed = if row.active() {
                        row.started.map_or(Duration::ZERO, |start| start.elapsed())
                    } else {
                        row.elapsed
                    };
                    let duration = if elapsed.as_secs() < 60 {
                        format!("{:.1} {}", elapsed.as_secs_f32(), t(Msg::BatchSeconds, cx))
                    } else {
                        format!("{}:{:02}", elapsed.as_secs() / 60, elapsed.as_secs() % 60)
                    };
                    let icon = if row.failed() {
                        IconName::TriangleAlert
                    } else if row.status == Some(0) {
                        IconName::CircleCheck
                    } else if row.active() {
                        IconName::SquareTerminal
                    } else {
                        IconName::X
                    };
                    let open = this.expanded == Some(i);
                    let muted = cx.theme().muted_foreground;
                    h_flex()
                        .id(("expand", i))
                        .test_support()
                        .h(height)
                        .w_full()
                        .gap_2()
                        .text_sm()
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .when(!row.lines.is_empty(), |d| {
                            d.cursor_pointer()
                                .hover(|d| d.bg(cx.theme().muted))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.expanded = (this.expanded != Some(i)).then_some(i);
                                    cx.notify();
                                }))
                        })
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w(px(100.))
                                .gap_2()
                                .overflow_hidden()
                                .child(
                                    Icon::new(if open {
                                        IconName::ChevronDown
                                    } else {
                                        IconName::ChevronRight
                                    })
                                    .small()
                                    .text_color(muted),
                                )
                                .child(div().truncate().child(row.name.clone())),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .w(px(155.))
                                .text_color(color)
                                .child(Icon::new(icon).small())
                                .child(t(state, cx)),
                        )
                        .child(div().w(px(80.)).children(row.status.map(|s| s.to_string())))
                        .child(div().w(px(100.)).text_right().child(duration))
                        .child(
                            h_flex()
                                .w(px(175.))
                                .justify_end()
                                .children(row.cut.then(|| {
                                    div()
                                        .text_color(cx.theme().danger)
                                        .child(t(Msg::BatchCut, cx))
                                }))
                                .children((!row.output.is_empty()).then(|| {
                                    Button::new(("copy-result", i))
                                        .small()
                                        .ghost()
                                        .icon(IconName::Copy)
                                        .tooltip(t(Msg::BatchCopy, cx))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.stop_propagation();
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                this.rows[i].output.clone(),
                                            ))
                                        }))
                                })),
                        )
                        .into_any_element()
                })
                .collect::<Vec<_>>()
        });
        let chips = [
            Msg::BatchAll,
            Msg::BatchRunning,
            Msg::BatchOk,
            Msg::BatchFailed,
            Msg::BatchCancelled,
            Msg::BatchWaiting,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, msg)| {
            let n = self
                .rows
                .iter()
                .filter(|r| msg == Msg::BatchAll || r.category() == msg)
                .count();
            Button::new(("filter", i))
                .small()
                .selected(self.filter == msg)
                .label(format!("{} ({n})", t(msg, cx)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.filter = msg;
                    cx.notify();
                }))
        })
        .collect::<Vec<_>>();
        let muted = cx.theme().muted_foreground;
        v_flex()
            .size_full()
            .p_4()
            .gap_3()
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_lg().child(self.label.clone()))
                    .child(
                        div()
                            .text_sm()
                            .text_color(muted)
                            .font_family(crate::variables::terminal_family(cx))
                            .truncate()
                            .id("batch-command")
                            .tooltip({
                                let command = self.command.clone();
                                move |window, cx| {
                                    gpui::component::tooltip::Tooltip::new(command.clone())
                                        .build(window, cx)
                                }
                            })
                            .child(self.command.replace('\n', " ⏎ ")),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .children(chips)
                    .child(div().flex_1())
                    .children(active.then(|| {
                        Button::new("cancel-batch")
                            .small()
                            .label(t(Msg::BatchCancel, cx))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cancel();
                                cx.notify()
                            }))
                    }))
                    .children(failed.then(|| {
                        Button::new("retry-batch")
                            .small()
                            .label(t(Msg::BatchRetry, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                confirm(
                                    this.workspace.clone(),
                                    this.label.clone(),
                                    Script::literal(this.command.clone()),
                                    this.rows
                                        .iter()
                                        .filter(|r| r.failed())
                                        .map(|r| r.id)
                                        .collect(),
                                    this.seconds,
                                    window,
                                    cx,
                                )
                            }))
                    })),
            )
            .child(
                h_flex()
                    .w_full()
                    .gap_2()
                    .pb_2()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .text_sm()
                    .text_color(muted)
                    .child(div().flex_1().min_w(px(100.)).child(t(Msg::Name, cx)))
                    .child(div().w(px(155.)).child(t(Msg::BatchState, cx)))
                    .child(div().w(px(80.)).child(t(Msg::BatchExit, cx)))
                    .child(
                        div()
                            .w(px(100.))
                            .text_right()
                            .child(t(Msg::BatchDuration, cx)),
                    )
                    .child(div().w(px(175.))),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .child(uniform_list("results", len, rows).size_full()),
            )
    }
}

#[cfg(test)]
impl Workspace {
    pub(crate) fn close_test_batch(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.close_tab(self.active.expect("active"), window, cx);
    }
    pub(crate) fn test_batch(
        &mut self,
        hosts: Vec<HostId>,
        command: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> WeakEntity<Results> {
        let owner = cx.weak_entity();
        let view =
            cx.new(|cx| Results::start(owner, "Test".into(), hosts, 60, command.to_owned(), cx));
        let weak = view.downgrade();
        self.push_tab(Content::Batch(view), window, cx);
        weak
    }
    pub(crate) fn expanded_lines(&self, cx: &App) -> usize {
        let Some(Content::Batch(view)) = self.active_tab().map(|t| &t.content) else {
            return 0;
        };
        let results = view.read(cx);
        results.expanded.map_or(0, |i| results.rows[i].lines.len())
    }
    pub(crate) fn received_partial(&self, cx: &App) -> bool {
        let Some(Content::Batch(view)) = self.active_tab().map(|t| &t.content) else {
            return false;
        };
        !view.read(cx).rows[0]
            .partial
            .lock()
            .expect("batch output lock poisoned")
            .stdout
            .is_empty()
    }
    pub(crate) fn batch_states(&self, cx: &App) -> Vec<(Msg, Option<u32>, bool, String)> {
        let Some(Content::Batch(view)) = self.active_tab().map(|t| &t.content) else {
            return vec![];
        };
        view.read(cx)
            .rows
            .iter()
            .map(|r| (r.state, r.status, r.cut, r.output.clone()))
            .collect()
    }
}
