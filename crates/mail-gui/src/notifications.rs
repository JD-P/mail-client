use super::{Backend, UiMessage};
use chrono::Utc;
use iced::Task;
use lizard_mail_backend::{BackendEvent, MessageId};
use std::collections::{HashSet, VecDeque};

const RECENT_LIMIT: usize = 4_096;
const MAIL_APP: &str = "Parr Mail";

pub(super) struct Notifications {
    pub(super) enabled: bool,
    since: i64,
    recent: VecDeque<MessageId>,
    seen: HashSet<MessageId>,
}

impl Default for Notifications {
    fn default() -> Self {
        Self {
            enabled: true,
            since: Utc::now().timestamp(),
            recent: VecDeque::new(),
            seen: HashSet::new(),
        }
    }
}

impl Notifications {
    pub(super) fn handle(&mut self, backend: Backend, events: &[BackendEvent]) -> Task<UiMessage> {
        if !self.enabled {
            return Task::none();
        }
        let ids = self.arrivals(events);
        if ids.is_empty() {
            return Task::none();
        }
        let since = self.since;
        Task::perform(
            async move {
                backend
                    .messages()
                    .eligible_desktop_notifications(ids, since)
                    .await
                    .map(|ids| ids.len())
                    .unwrap_or_default()
            },
            UiMessage::DesktopNotificationReady,
        )
    }

    fn arrivals(&mut self, events: &[BackendEvent]) -> Vec<MessageId> {
        let mut ids = Vec::new();
        for event in events {
            if event.kind != "message_ingested" || event.occurred_at < self.since {
                continue;
            }
            let Ok(id) = event.entity_id.parse() else {
                continue;
            };
            if self.seen.insert(id) {
                ids.push(id);
                self.recent.push_back(id);
                if self.recent.len() > RECENT_LIMIT {
                    if let Some(oldest) = self.recent.pop_front() {
                        self.seen.remove(&oldest);
                    }
                }
            }
        }
        ids
    }
}

pub(super) fn show(count: usize) -> Task<UiMessage> {
    let body = match count {
        0 => return Task::none(),
        1 => "New inbox message".into(),
        count => format!("{count} new inbox messages"),
    };
    platform::show(body)
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{Task, UiMessage, MAIL_APP};
    use std::collections::HashMap;
    use zbus::{zvariant::Value, Connection, Proxy};

    pub(super) fn show(body: String) -> Task<UiMessage> {
        Task::perform(
            async move {
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(5), notify(&body)).await;
            },
            |_| UiMessage::DesktopNotificationFinished,
        )
    }

    async fn notify(body: &str) -> zbus::Result<()> {
        let connection = Connection::session().await?;
        let notifications = Proxy::new(
            &connection,
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
        )
        .await?;
        let _: u32 = notifications
            .call(
                "Notify",
                &(
                    MAIL_APP,
                    0u32,
                    "io.github.jd_p.LizardMail",
                    MAIL_APP,
                    body,
                    Vec::<&str>::new(),
                    HashMap::<&str, Value<'_>>::new(),
                    -1i32,
                ),
            )
            .await?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::{Arc, Mutex};

        struct Manager(Arc<Mutex<Vec<String>>>);

        #[zbus::interface(name = "org.freedesktop.Notifications")]
        impl Manager {
            #[allow(clippy::too_many_arguments)]
            fn notify(
                &self,
                app: &str,
                _replace_id: u32,
                icon: &str,
                title: &str,
                body: &str,
                actions: Vec<String>,
                _hints: HashMap<String, zbus::zvariant::OwnedValue>,
                _timeout: i32,
            ) -> u32 {
                assert_eq!(app, MAIL_APP);
                assert_eq!(title, MAIL_APP);
                assert_eq!(icon, "io.github.jd_p.LizardMail");
                assert!(actions.is_empty());
                self.0.lock().unwrap().push(body.into());
                1
            }
        }

        #[tokio::test]
        #[ignore = "requires a dedicated dbus-run-session"]
        async fn sends_content_free_desktop_notification() {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let _server = zbus::connection::Builder::session()
                .unwrap()
                .name("org.freedesktop.Notifications")
                .unwrap()
                .serve_at("/org/freedesktop/Notifications", Manager(calls.clone()))
                .unwrap()
                .build()
                .await
                .unwrap();
            notify("New inbox message").await.unwrap();
            assert_eq!(*calls.lock().unwrap(), ["New inbox message"]);
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{Task, UiMessage, MAIL_APP};

    pub(super) fn show(body: String) -> Task<UiMessage> {
        Task::perform(
            async move {
                if matches!(mac_usernotifications::request_auth().await, Ok(true)) {
                    let _ = mac_usernotifications::Notification::new()
                        .title(MAIL_APP)
                        .message(&body)
                        .send()
                        .await;
                }
            },
            |_| UiMessage::DesktopNotificationFinished,
        )
    }
}

#[cfg(windows)]
mod platform {
    use super::{Task, UiMessage, MAIL_APP};
    use iced::window::{self, raw_window_handle::RawWindowHandle};
    use std::{
        mem::size_of,
        ptr::null_mut,
        sync::atomic::{AtomicU32, Ordering},
        time::Duration,
    };
    use windows_sys::Win32::UI::{
        Shell::{
            Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_RESPECT_QUIET_TIME,
            NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        },
        WindowsAndMessaging::{LoadIconW, IDI_APPLICATION},
    };

    static NEXT_ICON: AtomicU32 = AtomicU32::new(1);

    pub(super) fn show(body: String) -> Task<UiMessage> {
        let icon = NEXT_ICON.fetch_add(1, Ordering::Relaxed);
        window::get_latest().and_then(move |window| {
            let body = body.clone();
            window::run_with_handle(window, move |handle| {
                let RawWindowHandle::Win32(handle) = handle.as_raw() else {
                    return false;
                };
                let mut data = NOTIFYICONDATAW {
                    cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: handle.hwnd.get() as _,
                    uID: icon,
                    uFlags: NIF_ICON | NIF_TIP,
                    ..Default::default()
                };
                write_wide(&mut data.szTip, MAIL_APP);
                // Both icon handles are shared. Prefer the application's
                // embedded Parr Mail resource in packaged Windows builds.
                unsafe {
                    data.hIcon = LoadIconW(
                        handle.hinstance.map_or(null_mut(), |instance| instance.get() as _),
                        1usize as *const u16,
                    );
                    if data.hIcon.is_null() {
                        data.hIcon = LoadIconW(null_mut(), IDI_APPLICATION);
                    }
                    if Shell_NotifyIconW(NIM_ADD, &data) == 0 {
                        return false;
                    }
                    write_wide(&mut data.szInfoTitle, MAIL_APP);
                    write_wide(&mut data.szInfo, &body);
                    data.uFlags = NIF_INFO;
                    data.dwInfoFlags = NIIF_INFO | NIIF_RESPECT_QUIET_TIME;
                    if Shell_NotifyIconW(NIM_MODIFY, &data) == 0 {
                        Shell_NotifyIconW(NIM_DELETE, &data);
                        return false;
                    }
                }
                true
            })
            .then(move |shown| {
                if !shown {
                    return Task::none();
                }
                Task::perform(
                    async { tokio::time::sleep(Duration::from_secs(25)).await },
                    move |_| window,
                )
                .then(move |window| {
                    window::run_with_handle(window, move |handle| {
                        if let RawWindowHandle::Win32(handle) = handle.as_raw() {
                            let data = NOTIFYICONDATAW {
                                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                                hWnd: handle.hwnd.get() as _,
                                uID: icon,
                                ..Default::default()
                            };
                            // Remove only the icon allocated for this notification.
                            unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
                        }
                        UiMessage::DesktopNotificationFinished
                    })
                })
            })
        })
    }

    fn write_wide(target: &mut [u16], value: &str) {
        let available = target.len().saturating_sub(1);
        for (slot, code) in target[..available].iter_mut().zip(value.encode_utf16()) {
            *slot = code;
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::{Task, UiMessage};

    pub(super) fn show(_body: String) -> Task<UiMessage> {
        Task::none()
    }
}
