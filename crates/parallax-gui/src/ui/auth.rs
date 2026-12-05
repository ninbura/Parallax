//! First-run admin password setup and sign-in screen.

use dioxus::prelude::*;

use crate::types::AuthStatus;
use crate::ui::components::CopyCommand;
use crate::ui::components::FloatField;
use crate::ui::icons::IconAlert;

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
        // Centred: the port above the title and form.
        div { class: "relative z-10 min-h-[100dvh] text-px-ink flex flex-col items-center justify-center gap-7 p-6 pt-safe pb-safe",
            // Bead, live, in his app-icon tile: /assets/signin.js mounts the WebGL renderer
            // (assets/source/bead.js) here. Without WebGL it stays an empty dark tile.
            div {
                id: "px-signin-bead",
                class: "px-port relative shrink-0 size-[152px] rounded-[34px]",
                aria_hidden: "true",
            }
            div { class: "w-full max-w-[340px] space-y-6",
                div { class: "flex flex-col items-center text-center",
                    h1 { class: "font-display text-[30px] font-[650] tracking-[-0.035em]",
                        if needs_setup { "Set up Parallax" } else { "Sign in to Parallax" }
                    }
                    if needs_setup {
                        p { class: "mt-1.5 text-xs text-px-ink-2", "First start · local Argon2id account" }
                    }
                }

                if let Some(msg) = err_msg.read().as_ref() {
                    div { role: "alert", class: "px-alert",
                        span { class: "shrink-0 mt-px", IconAlert {} }
                        span { "{msg}" }
                    }
                }

                form { class: "space-y-3.5", onsubmit: submit,
                    if needs_setup {
                        FloatField {
                            id: "px-tok",
                            label: "One-time setup token",
                            autocomplete: "off",
                            mono: true,
                            value: setup_token.read().clone(),
                            on_input: move |v| setup_token.set(v),
                        }
                        if let Some(path) = &token_hint {
                            p { class: "-mt-1.5 px-1 text-xs text-px-muted tabular-mono break-all",
                                "32-character hex token, read from {path}"
                            }
                        }
                    }
                    FloatField {
                        id: "px-pw",
                        label: if needs_setup { "New password (min 8 chars)" } else { "Password" },
                        autocomplete: if needs_setup { "new-password" } else { "current-password" },
                        mono: false,
                        value: password.read().clone(),
                        on_input: move |v| password.set(v),
                    }
                    if needs_setup {
                        FloatField {
                            id: "px-pw2",
                            label: "Confirm password",
                            autocomplete: "new-password",
                            mono: false,
                            value: confirm.read().clone(),
                            on_input: move |v| confirm.set(v),
                        }
                    }
                    button {
                        r#type: "submit",
                        disabled: *busy.read(),
                        class: "px-btn w-full h-11 px-4 text-sm font-semibold cursor-pointer disabled:opacity-50",
                        if *busy.read() {
                            "Working…"
                        } else if needs_setup {
                            "Create admin password"
                        } else {
                            "Sign in"
                        }
                    }
                }

                p { class: "text-center text-xs text-px-ink-2",
                    if needs_setup {
                        "You can also set the password from the host with "
                        CopyCommand { cmd: "parallax gui password" }
                        " or restore a backup with "
                        code { class: "tabular-mono text-px-ink-2", "parallax backup restore <file>" }
                        "."
                    } else {
                        "Forgot it? Run "
                        CopyCommand { cmd: "parallax gui password" }
                        " on the gateway."
                    }
                }
                p { class: "-mt-3 text-center text-xs text-px-ink-2",
                    "Gateway · "
                    span { class: "tabular-mono", "{listen_label}" }
                }
            }
        }
    }
}
