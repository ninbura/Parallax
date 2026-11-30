//! First-run admin password setup and sign-in screen.

use dioxus::prelude::*;

use crate::types::AuthStatus;

use super::icons::ApertureLogo;

#[component]
pub fn AuthScreen(status: AuthStatus, on_authenticated: EventHandler<AuthStatus>) -> Element {
    let mut setup_token = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut confirm = use_signal(String::new);
    let mut err_msg = use_signal(|| Option::<String>::None);
    #[cfg(feature = "web")]
    let mut busy = use_signal(|| false);
    #[cfg(not(feature = "web"))]
    let busy = use_signal(|| false);

    let needs_setup = status.needs_setup;
    let listen_label = status.listen_label.clone();
    let token_hint = status.setup_token_hint.clone();

    let submit = move |ev: FormEvent| {
        ev.prevent_default();
        let tok = setup_token.read().trim().to_string();
        let pw = password.read().clone();
        let cf = confirm.read().clone();
        if needs_setup {
            if tok.is_empty() {
                err_msg.set(Some(
                    "Enter the one-time setup token from the gateway host.".into(),
                ));
                return;
            }
            if pw.chars().count() < 8 {
                err_msg.set(Some("Password must be at least 8 characters.".into()));
                return;
            }
            if pw != cf {
                err_msg.set(Some("Passwords do not match.".into()));
                return;
            }
        } else if pw.is_empty() {
            err_msg.set(Some("Enter your admin password.".into()));
            return;
        }
        #[cfg(feature = "web")]
        {
            let endpoint = if needs_setup {
                "/api/auth/setup"
            } else {
                "/api/auth/login"
            };
            let setup_token_val = needs_setup.then_some(tok);
            spawn(async move {
                busy.set(true);
                err_msg.set(None);
                let body = crate::types::PasswordRequest {
                    password: pw,
                    setup_token: setup_token_val,
                };
                match crate::client::post_json::<_, AuthStatus>(endpoint, &body).await {
                    Ok(st) => on_authenticated.call(st),
                    Err(e) => err_msg.set(Some(e.message)),
                }
                busy.set(false);
            });
        }
        #[cfg(not(feature = "web"))]
        {
            let _ = (&on_authenticated, &busy, &tok);
        }
    };

    rsx! {
        div { class: "min-h-screen bg-px-canvas text-px-ink flex items-center justify-center p-6",
            div { class: "w-full max-w-sm bg-px-surface border border-px-border rounded-xl p-6 shadow-2xl space-y-5",
                div { class: "flex items-center gap-3",
                    ApertureLogo { size: 34 }
                    div {
                        h1 { class: "text-base font-semibold tracking-tight",
                            if needs_setup { "Set Up Parallax Admin" } else { "Sign in to Parallax" }
                        }
                        p { class: "text-xs text-px-muted tabular-mono",
                            if needs_setup { "First start · local Argon2id account" } else { "{listen_label}" }
                        }
                    }
                }

                if let Some(msg) = err_msg.read().as_ref() {
                    div { class: "px-3 py-2 rounded-lg bg-px-crimson-soft border border-px-crimson-ring text-xs text-px-ink",
                        "{msg}"
                    }
                }

                form { class: "space-y-3.5", onsubmit: submit,
                    if needs_setup {
                        div { class: "space-y-1",
                            label { class: "block text-xs text-px-ink-2", r#for: "px-tok", "One-time setup token" }
                            input {
                                id: "px-tok",
                                r#type: "password",
                                autocomplete: "off",
                                placeholder: "32-char hex token from gateway host",
                                class: "w-full px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-sm tabular-mono text-px-ink focus:outline-none focus:border-px-crimson",
                                value: "{setup_token}",
                                oninput: move |e| setup_token.set(e.value()),
                            }
                            if let Some(path) = &token_hint {
                                p { class: "text-[11px] text-px-muted tabular-mono break-all",
                                    "Read from {path}"
                                }
                            }
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "block text-xs text-px-ink-2", r#for: "px-pw",
                            if needs_setup { "New admin password (min 8 chars)" } else { "Admin password" }
                        }
                        input {
                            id: "px-pw",
                            r#type: "password",
                            autocomplete: if needs_setup { "new-password" } else { "current-password" },
                            class: "w-full px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-sm text-px-ink focus:outline-none focus:border-px-crimson",
                            value: "{password}",
                            oninput: move |e| password.set(e.value()),
                        }
                    }
                    if needs_setup {
                        div { class: "space-y-1",
                            label { class: "block text-xs text-px-ink-2", r#for: "px-pw2", "Confirm password" }
                            input {
                                id: "px-pw2",
                                r#type: "password",
                                autocomplete: "new-password",
                                class: "w-full px-3 py-2 rounded-lg bg-px-canvas border border-px-border text-sm text-px-ink focus:outline-none focus:border-px-crimson",
                                value: "{confirm}",
                                oninput: move |e| confirm.set(e.value()),
                            }
                        }
                    }
                    button {
                        r#type: "submit",
                        disabled: *busy.read(),
                        class: "w-full py-2 px-4 rounded-lg bg-px-crimson text-white text-sm font-medium hover:brightness-110 transition cursor-pointer disabled:opacity-50",
                        if *busy.read() {
                            "Working…"
                        } else if needs_setup {
                            "Create Admin Password"
                        } else {
                            "Sign In"
                        }
                    }
                }

                if needs_setup {
                    div { class: "pt-3 border-t border-px-border text-xs text-px-muted",
                        "You can also initialize or reset the password from the host with "
                        code { class: "tabular-mono text-px-ink-2", "parallax gui password" }
                        " or restore a backup with "
                        code { class: "tabular-mono text-px-ink-2", "parallax backup restore <file>" }
                        "."
                    }
                }
            }
        }
    }
}
