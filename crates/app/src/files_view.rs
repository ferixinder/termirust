//! Two places with files next to each other, and the copies between them.

use futures_lite::future::or;
use gpui::assets::IconName;
use gpui::component::button::{Button, ButtonVariants as _};
use gpui::component::checkbox::Checkbox;
use gpui::component::progress::Progress as ProgressBar;
use gpui::component::resizable::{h_resizable, resizable_panel};
use gpui::component::{ActiveTheme as _, Icon, Sizable as _, h_flex, v_flex};
use gpui::prelude::FluentBuilder as _;
use gpui::*;
use termirust_files::{Conflict, Decision, Place, Policy, Progress, Report, Transfer};
use termirust_i18n::Msg;

use crate::browser::{Browser, BrowserEvent, file_error, size_text};
use crate::dial::error_line;
use crate::i18n::{i18n, t};
use crate::pane::Source;

/// Files that could not be copied are listed up to this number.
const SHOWN_FAILURES: usize = 20;

struct Question {
    conflict: Conflict,
    answer: async_channel::Sender<Decision>,
}

struct Job {
    id: usize,
    title: SharedString,
    progress: Progress,
    question: Option<Question>,
    /// Whether the next answer counts for all other files too.
    for_all: bool,
    cancel: async_channel::Sender<()>,
    /// What came of it.
    result: Option<(SharedString, Vec<SharedString>)>,
    _tasks: [Task<()>; 3],
}

pub struct FilesView {
    browsers: [Entity<Browser>; 2],
    /// The side that was used last.
    focused: usize,
    jobs: Vec<Job>,
    next_id: usize,
    _events: Vec<Subscription>,
}

impl Focusable for FilesView {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.browsers[self.focused].focus_handle(cx)
    }
}

impl FilesView {
    pub fn new(source: Option<Source>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let browsers = [
            cx.new(|cx| Browser::new(0, Some(Source::Local), window, cx)),
            cx.new(|cx| Browser::new(1, source, window, cx)),
        ];
        let mut events = Vec::new();
        for (side, browser) in browsers.iter().enumerate() {
            events.push(
                cx.subscribe_in(browser, window, move |this, _, event, window, cx| {
                    this.on_browser(side, event, window, cx);
                }),
            );
            // The tab shows the name of the host.
            events.push(cx.observe(browser, |_, _, cx| cx.notify()));
            let focus = browser.focus_handle(cx);
            events.push(cx.on_focus_in(&focus, window, move |this, _, _| this.focused = side));
        }
        Self {
            browsers,
            focused: 1,
            jobs: Vec::new(),
            next_id: 0,
            _events: events,
        }
    }

    pub fn title(&self, cx: &App) -> SharedString {
        self.browsers[1].read(cx).name(cx)
    }

    /// The host opened on the right pane, if any.
    pub fn host(&self, cx: &App) -> Option<termirust_vault::HostId> {
        match self.browsers[1].read(cx).source() {
            Some(Source::Host(id)) => Some(id),
            _ => None,
        }
    }

    fn on_browser(
        &mut self,
        side: usize,
        event: &BrowserEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            BrowserEvent::Send(paths) => {
                if let Some(from) = self.browsers[side].read(cx).spot() {
                    self.copy(from.place, paths.clone(), 1 - side, window, cx);
                }
            }
            BrowserEvent::Receive { from, paths } => {
                self.copy(from.clone(), paths.clone(), side, window, cx);
            }
        }
    }

    fn copy(
        &mut self,
        from: Place,
        paths: Vec<String>,
        to: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let browser = self.browsers[to].clone();
        let Some(target) = browser.read(cx).spot() else {
            return;
        };
        let directory = &target.directory;
        let count = i18n(cx).text_with(Msg::FilesCount, "count", paths.len());
        let title = format!("{count} → {} {directory}", browser.read(cx).name(cx));
        let mut transfer = Transfer::new(from, paths, target.place.clone(), directory);
        let mut progress = transfer.progress();
        let (ask, questions) = async_channel::bounded(1);
        let (cancel, cancelled) = async_channel::bounded::<()>(1);
        let decide = move |conflict| {
            let ask = ask.clone();
            async move {
                let (answer, answered) = async_channel::bounded(1);
                // Nobody is there to answer once the view is gone.
                let _ = ask.send(Question { conflict, answer }).await;
                answered.recv().await.unwrap_or(Decision {
                    policy: Policy::Skip,
                    apply_to_all: true,
                })
            }
        };
        let work = cx.background_spawn(async move {
            let copied = async { Some(transfer.copy(decide).await) };
            let result = or(copied, async {
                let _ = cancelled.recv().await;
                None
            })
            .await;
            if result.is_none() {
                let _ = transfer.discard_partial_files().await;
            }
            result
        });

        self.next_id += 1;
        let id = self.next_id;
        let done = cx.spawn_in(window, async move |this, cx| {
            let result = work.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.finish(id, result, cx);
                browser.update(cx, |browser, cx| browser.refresh_at(&target, window, cx));
            });
        });
        let watched = cx.spawn(async move |this, cx| {
            while progress.changed().await.is_ok() {
                let now = progress.borrow_and_update().clone();
                let shown = this.update(cx, |this, cx| {
                    if let Some(job) = this.job(id) {
                        job.progress = now;
                    }
                    cx.notify();
                });
                if shown.is_err() {
                    break;
                }
            }
        });
        let asked = cx.spawn(async move |this, cx| {
            while let Ok(question) = questions.recv().await {
                let shown = this.update(cx, |this, cx| {
                    if let Some(job) = this.job(id) {
                        job.question = Some(question);
                    }
                    cx.notify();
                });
                if shown.is_err() {
                    break;
                }
            }
        });
        self.jobs.push(Job {
            id,
            title: title.into(),
            progress: Progress::default(),
            question: None,
            for_all: false,
            cancel,
            result: None,
            _tasks: [done, watched, asked],
        });
        cx.notify();
    }

    fn job(&mut self, id: usize) -> Option<&mut Job> {
        self.jobs.iter_mut().find(|job| job.id == id)
    }

    /// `None` when the user cancelled it.
    fn finish(
        &mut self,
        id: usize,
        result: Option<Result<Report, termirust_files::Error>>,
        cx: &mut Context<Self>,
    ) {
        let result = match result {
            None => (t(Msg::CopyCancelled, cx), Vec::new()),
            Some(Err(err)) => (t(Msg::CopyFailed, cx), vec![t(file_error(&err), cx)]),
            Some(Ok(report)) => {
                let mut text = i18n(cx).text_with(Msg::CopyDone, "count", report.copied);
                if report.skipped > 0 {
                    let skipped = i18n(cx).text_with(Msg::CopySkipped, "count", report.skipped);
                    text = format!("{text} · {skipped}");
                }
                let all = report.failures.len();
                let mut failures: Vec<SharedString> = report
                    .failures
                    .iter()
                    .take(SHOWN_FAILURES)
                    .map(|f| format!("{}: {}", f.path, t(file_error(&f.error), cx)).into())
                    .collect();
                if all > SHOWN_FAILURES {
                    failures.push(format!("… +{}", all - SHOWN_FAILURES).into());
                }
                (text.into(), failures)
            }
        };
        if let Some(job) = self.job(id) {
            job.question = None;
            job.result = Some(result);
        }
        cx.notify();
    }

    fn answer(&mut self, id: usize, policy: Policy, cx: &mut Context<Self>) {
        if let Some(job) = self.job(id)
            && let Some(question) = job.question.take()
        {
            let _ = question.answer.try_send(Decision {
                policy,
                apply_to_all: job.for_all,
            });
        }
        cx.notify();
    }

    #[cfg(test)]
    pub fn browsers(&self) -> &[Entity<Browser>; 2] {
        &self.browsers
    }

    #[cfg(test)]
    pub fn asks(&self) -> bool {
        self.jobs.iter().any(|job| job.question.is_some())
    }

    #[cfg(test)]
    pub fn answer_first(&mut self, policy: Policy, cx: &mut Context<Self>) {
        if let Some(job) = self.jobs.first() {
            self.answer(job.id, policy, cx);
        }
    }

    fn render_question(&self, job: &Job, question: &Question, cx: &mut Context<Self>) -> Div {
        let id = job.id;
        let conflict = &question.conflict;
        let resumable = conflict.resumable_bytes.is_some();
        let msg = if conflict.existing.is_some() {
            Msg::CopyExists
        } else {
            Msg::CopyPartial
        };
        let mut choices = vec![
            (Policy::Overwrite, Msg::CopyOverwrite),
            (Policy::Rename, Msg::CopyKeepBoth),
            (Policy::Skip, Msg::CopySkip),
        ];
        if resumable {
            choices.insert(0, (Policy::Resume, Msg::CopyResume));
        }
        v_flex()
            .w_full()
            .gap_2()
            .child(div().text_sm().child(t(msg, cx)))
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .truncate()
                    .child(conflict.destination.clone()),
            )
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .children(choices.into_iter().map(|(policy, label)| {
                        Button::new(SharedString::from(format!("{label:?}-{id}")))
                            .outline()
                            .small()
                            .label(t(label, cx))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.answer(id, policy, cx);
                            }))
                    }))
                    .child(
                        Checkbox::new(("for-all", id))
                            .checked(job.for_all)
                            .label(t(Msg::CopyForAll, cx))
                            .on_change(cx.listener(move |this, checked: &bool, _, cx| {
                                if let Some(job) = this.job(id) {
                                    job.for_all = *checked;
                                }
                                cx.notify();
                            })),
                    ),
            )
    }

    fn render_job(&self, job: &Job, cx: &mut Context<Self>) -> impl IntoElement + use<> {
        let id = job.id;
        let theme = cx.theme();
        let (muted, border) = (theme.muted_foreground, theme.border);
        let progress = &job.progress;
        let locale = i18n(cx).locale();
        let percent = if progress.bytes_total == 0 {
            0.
        } else {
            (progress.bytes_done as f64 / progress.bytes_total as f64 * 100.) as f32
        };
        let status = match &job.result {
            Some((text, _)) => text.clone(),
            None => format!(
                "{}/{} · {} / {}",
                progress.files_done,
                progress.files_total,
                size_text(progress.bytes_done, locale),
                size_text(progress.bytes_total, locale)
            )
            .into(),
        };
        let failures = job.result.iter().flat_map(|(_, failures)| failures);
        let failures: Vec<_> = failures.map(|line| error_line(line.clone(), cx)).collect();
        let close = Button::new(("job", id))
            .ghost()
            .xsmall()
            .icon(IconName::X)
            .accessibility_label(t(Msg::Cancel, cx))
            .on_click(cx.listener(move |this, _, _, cx| {
                let over = |job: &Job| job.id == id && job.result.is_some();
                if this.jobs.iter().any(over) {
                    this.jobs.retain(|job| job.id != id);
                } else if let Some(job) = this.job(id) {
                    let _ = job.cancel.try_send(());
                }
                cx.notify();
            }));
        v_flex()
            .flex_shrink_0()
            .w_full()
            .px_4()
            .py_2()
            .gap_2()
            .border_t_1()
            .border_color(border)
            .child(
                h_flex()
                    .w_full()
                    .gap_3()
                    .child(
                        Icon::new(IconName::ArrowLeftRight)
                            .small()
                            .text_color(muted),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_sm()
                            .child(job.title.clone()),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .text_color(muted)
                            .child(status),
                    )
                    .child(close),
            )
            .when(job.result.is_none(), |this| {
                this.child(ProgressBar::new(("progress", id)).value(percent))
            })
            .when_some(job.question.as_ref(), |this, question| {
                this.child(self.render_question(job, question, cx))
            })
            .children(failures)
    }
}

impl Render for FilesView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let [left, right] = self.browsers.clone();
        let jobs: Vec<_> = self
            .jobs
            .iter()
            .rev()
            .map(|job| self.render_job(job, cx).into_any_element())
            .collect();
        v_flex()
            .size_full()
            .child(
                div().flex_1().min_h_0().w_full().child(
                    h_resizable("files")
                        .child(resizable_panel().child(left))
                        .child(resizable_panel().child(right)),
                ),
            )
            .when(!jobs.is_empty(), |this| {
                this.child(
                    v_flex()
                        .id("jobs")
                        .flex_shrink_0()
                        .w_full()
                        .max_h(px(260.))
                        .overflow_y_scroll()
                        .bg(cx.theme().sidebar)
                        .children(jobs),
                )
            })
    }
}
