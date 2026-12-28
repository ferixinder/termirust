use super::*;
struct Row {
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
    fn failed(&self) -> bool {
        matches!(
            self.state,
            Msg::BatchLogin | Msg::BatchFailed | Msg::BatchTimeout
        ) || self.status.is_some_and(|s| s != 0)
    }
}
pub(crate) struct Results {
    workspace: WeakEntity<Workspace>,
    snippet: SnippetId,
    seconds: u64,
    rows: Vec<Row>,
    expanded: Option<usize>,
    workers: Vec<Task<()>>,
}
impl Results {
    pub(super) fn start(
        workspace: WeakEntity<Workspace>,
        snippet: SnippetId,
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
                    let Ok((route, trusted)) = this.update(cx, |this, cx| {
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
                        (plan, Arc::new(Trusted::new(&d.known_hosts)))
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
                            .exec_capped(command.clone(), 256 * 1024)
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
                            match result {
                                Err(msg) => row.state = msg,
                                Ok((out, cut)) => {
                                    row.status = out.exit_status;
                                    row.cut = cut;
                                    row.state = if row.status.is_some() {
                                        Msg::BatchExit
                                    } else {
                                        Msg::BatchFailed
                                    };
                                    row.output = clean(&out.stdout);
                                    if !out.stderr.is_empty() {
                                        if !row.output.is_empty() {
                                            row.output.push('\n');
                                        }
                                        row.output.push_str(&clean(&out.stderr));
                                    }
                                    let end = row.output.floor_char_boundary(256 * 1024);
                                    row.cut |= end < row.output.len();
                                    row.output.truncate(end);
                                }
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
        Self {
            workspace,
            snippet,
            seconds,
            rows,
            expanded: None,
            workers,
        }
    }
    pub(crate) fn clear(&mut self) {
        self.workers.clear();
        self.expanded = None;
        self.rows.clear();
    }
    fn cancel(&mut self) {
        self.workers.clear();
        for row in &mut self.rows {
            if matches!(
                row.state,
                Msg::BatchWaiting | Msg::BatchConnecting | Msg::BatchRunning
            ) {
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
    let mut chars = s.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        let code = match c {
            '\x1b' => chars.next(),
            '\u{9b}' => Some('['),
            '\u{9d}' => Some(']'),
            '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => Some('P'),
            _ => {
                if c == '\n' || !c.is_control() {
                    out.push(c)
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
impl Render for Results {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let ok = self.rows.iter().filter(|r| r.status == Some(0)).count();
        let failed = self.rows.iter().filter(|r| r.failed()).count();
        let rows = cx.processor(|this, range: std::ops::Range<usize>, _, cx| {
            range
                .map(|i| {
                    let row = &this.rows[i];
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new(("expand", i))
                                .label(row.name.clone())
                                .selected(this.expanded == Some(i))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.expanded = (this.expanded != Some(i)).then_some(i);
                                    cx.notify();
                                })),
                        )
                        .child(t(row.state, cx))
                        .children(row.status.map(|s| s.to_string()))
                        .child(format!("{:.2?}", row.elapsed))
                        .children(row.cut.then(|| t(Msg::BatchCut, cx)))
                        .child(
                            Button::new(("copy-result", i))
                                .label(t(Msg::BatchCopy, cx))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        this.rows[i].output.clone(),
                                    ))
                                })),
                        )
                })
                .collect::<Vec<_>>()
        });
        v_flex()
            .size_full()
            .p_4()
            .gap_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(format!(
                        "{ok} {}, {failed} {}",
                        t(Msg::BatchOk, cx),
                        t(Msg::BatchFailed, cx)
                    ))
                    .child(
                        Button::new("cancel-batch")
                            .label(t(Msg::BatchCancel, cx))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.cancel();
                                cx.notify()
                            })),
                    )
                    .child(
                        Button::new("retry-batch")
                            .disabled(failed == 0)
                            .label(t(Msg::BatchRetry, cx))
                            .on_click(cx.listener(|this, _, window, cx| {
                                review(
                                    this.workspace.clone(),
                                    this.snippet,
                                    this.rows
                                        .iter()
                                        .filter(|r| r.failed())
                                        .map(|r| r.id)
                                        .collect(),
                                    this.seconds,
                                    window,
                                    cx,
                                )
                            })),
                    ),
            )
            .child(uniform_list("results", self.rows.len(), rows).flex_1())
            .children(self.expanded.map(|i| {
                div()
                    .id("output")
                    .h(px(240.))
                    .overflow_scroll()
                    .child(self.rows[i].output.clone())
            }))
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
            cx.new(|cx| Results::start(owner, SnippetId::new(), hosts, 60, command.to_owned(), cx));
        let weak = view.downgrade();
        self.push_tab(Content::Batch(view), window, cx);
        weak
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
