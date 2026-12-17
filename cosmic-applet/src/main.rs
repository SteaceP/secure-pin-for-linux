mod status;

use cosmic::app::Task;
use cosmic::applet::{menu_button, padded_control};
use cosmic::iced::platform_specific::shell::commands::popup::{destroy_popup, get_popup};
use cosmic::iced::{window, Length, Subscription};
use cosmic::widget::{container, divider, text, Column, Row};
use cosmic::{Action, Element};
use std::time::Duration;

use status::{fetch_snapshot, spawn_settings, AppletSnapshot, HealthLevel};

const APP_ID: &str = "io.github.securepin.CosmicApplet";

#[derive(Debug, Clone)]
pub enum Message {
    TogglePopup,
    PopupClosed(window::Id),
    Refresh,
    SnapshotLoaded(AppletSnapshot),
    OpenSettings(Option<&'static str>),
}

pub struct SecurePinApplet {
    core: cosmic::Core,
    popup: Option<window::Id>,
    snapshot: AppletSnapshot,
    refreshing: bool,
}

impl cosmic::Application for SecurePinApplet {
    type Executor = cosmic::executor::Default;
    type Flags = ();
    type Message = Message;

    const APP_ID: &'static str = APP_ID;

    fn core(&self) -> &cosmic::Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut cosmic::Core {
        &mut self.core
    }

    fn init(core: cosmic::Core, _flags: ()) -> (Self, Task<Message>) {
        let app = Self {
            core,
            popup: None,
            snapshot: AppletSnapshot::default(),
            refreshing: true,
        };
        let task = Task::perform(fetch_snapshot(), |snap| {
            Action::App(Message::SnapshotLoaded(snap))
        });
        (app, task)
    }

    fn on_close_requested(&self, id: window::Id) -> Option<Message> {
        Some(Message::PopupClosed(id))
    }

    fn subscription(&self) -> Subscription<Message> {
        cosmic::iced::time::every(Duration::from_secs(30)).map(|_| Message::Refresh)
    }

    fn style(&self) -> Option<cosmic::iced::theme::Style> {
        Some(cosmic::applet::style())
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::TogglePopup => {
                if let Some(p) = self.popup.take() {
                    return destroy_popup(p);
                } else if let Some(main_id) = self.core.main_window_id() {
                    let new_id = window::Id::unique();
                    self.popup = Some(new_id);
                    let popup_settings = self
                        .core
                        .applet
                        .get_popup_settings(main_id, new_id, None, None, None);
                    let refresh_task = if !self.refreshing {
                        self.refreshing = true;
                        Task::perform(fetch_snapshot(), |snap| {
                            Action::App(Message::SnapshotLoaded(snap))
                        })
                    } else {
                        Task::none()
                    };
                    return Task::batch([get_popup(popup_settings), refresh_task]);
                }
            }
            Message::PopupClosed(id) => {
                if self.popup == Some(id) {
                    self.popup = None;
                }
            }
            Message::Refresh => {
                if !self.refreshing {
                    self.refreshing = true;
                    return Task::perform(fetch_snapshot(), |snap| {
                        Action::App(Message::SnapshotLoaded(snap))
                    });
                }
            }
            Message::SnapshotLoaded(snap) => {
                self.snapshot = snap;
                self.refreshing = false;
            }
            Message::OpenSettings(arg) => {
                spawn_settings(arg);
                if let Some(p) = self.popup.take() {
                    return destroy_popup(p);
                }
            }
        }
        Task::none()
    }

    fn view(&self) -> Element<'_, Message> {
        self.core
            .applet
            .icon_button(self.snapshot.icon_name)
            .on_press(Message::TogglePopup)
            .into()
    }

    fn view_window(&self, _id: window::Id) -> Element<'_, Message> {
        let status_badge = match self.snapshot.level {
            HealthLevel::Healthy => "OK",
            HealthLevel::Warning => "WARN",
            HealthLevel::Error => "ALERT",
        };

        let mut content = Column::new()
            .spacing(6)
            .padding([8, 0])
            .push(padded_control(
                Column::new()
                    .spacing(2)
                    .push(
                        Row::new()
                            .spacing(8)
                            .push(text::title4(&self.snapshot.headline))
                            .push(text::caption(status_badge)),
                    )
                    .push(text::caption(&self.snapshot.subheadline)),
            ))
            .push(padded_control(
                Column::new()
                    .spacing(2)
                    .push(text::body(&self.snapshot.health_summary))
                    .push_maybe(if self.snapshot.scopes_summary.is_empty() {
                        None
                    } else {
                        Some(text::caption(&self.snapshot.scopes_summary))
                    }),
            ));

        if !self.snapshot.issues.is_empty() {
            content = content.push(padded_control(divider::horizontal::default()));
            for issue in &self.snapshot.issues {
                let tag = if issue.status == "fail" {
                    "FAIL"
                } else {
                    "WARN"
                };
                let mut issue_col = Column::new()
                    .spacing(1)
                    .push(text::body(format!("[{tag}] {}", issue.title)))
                    .push(text::caption(&issue.detail));
                if !issue.remediation.is_empty() {
                    issue_col = issue_col.push(text::caption(format!("Fix: {}", issue.remediation)));
                }
                content = content.push(padded_control(issue_col));
            }
        }

        content = content
            .push(padded_control(divider::horizontal::default()))
            .push(
                menu_button(
                    text::body(if self.refreshing {
                        "Refreshing Status & Health…"
                    } else {
                        "Refresh Status & Health"
                    })
                    .width(Length::Fill),
                )
                .on_press(Message::Refresh),
            );

        if self.snapshot.is_enrolled {
            content = content.push(
                menu_button(text::body("Test PIN").width(Length::Fill))
                    .on_press(Message::OpenSettings(Some("--verify"))),
            );
            if self.snapshot.pcr7_mismatch {
                content = content.push(
                    menu_button(text::body("Fix PCR 7 Mismatch").width(Length::Fill))
                        .on_press(Message::OpenSettings(Some("--diagnostics"))),
                );
            }
            if self.snapshot.keyring_stale {
                content = content.push(
                    menu_button(text::body("Sync Keyring Password").width(Length::Fill))
                        .on_press(Message::OpenSettings(Some("--sync-keyring"))),
                );
            }
            content = content.push(
                menu_button(text::body("Change PIN").width(Length::Fill))
                    .on_press(Message::OpenSettings(Some("--setup"))),
            );
        } else {
            content = content.push(
                menu_button(text::body("Set Up PIN").width(Length::Fill))
                    .on_press(Message::OpenSettings(Some("--setup"))),
            );
        }

        content = content
            .push(
                menu_button(text::body("Run Full Diagnostics").width(Length::Fill))
                    .on_press(Message::OpenSettings(Some("--diagnostics"))),
            )
            .push(
                menu_button(text::body("Open Secure PIN Settings").width(Length::Fill))
                    .on_press(Message::OpenSettings(None)),
            );

        self.core
            .applet
            .popup_container(container(content).width(Length::Fill))
            .into()
    }
}

fn main() -> cosmic::iced::Result {
    cosmic::applet::run::<SecurePinApplet>(())
}
