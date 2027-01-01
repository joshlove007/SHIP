// The code page's "Use a passkey": asks the portal for a passkey request, lets the browser answer it, and posts the answer.
// The broker checks it; nothing here decides anything.
import { supported, get } from "./passkeys.js";

const box = document.querySelector("[data-passkey-signin]");
if (box && supported()) {
    const button = box.querySelector("button[type=button]");
    const form = box.querySelector("form");
    const status = box.querySelector("[data-passkey-status]");
    box.hidden = false;

    const say = message => { status.textContent = message; };

    button.addEventListener("click", async () => {
        button.disabled = true;
        say("");
        try {
            const body = new FormData(form);
            body.delete("response");
            const reply = await fetch(box.dataset.optionsUrl, { method: "POST", body, credentials: "same-origin" });
            const answer = reply.ok ? await reply.json() : {};
            if (typeof answer.redirect === "string" && answer.redirect.startsWith("/") && !answer.redirect.startsWith("//")) {
                location.assign(answer.redirect);
                return;
            }

            if (typeof answer.options !== "string") {
                say("A passkey can't be used for this sign-in right now. Enter the code from your authenticator app.");
                return;
            }

            const result = await get(answer.options);
            if (result.error) {
                say(result.error === "NotAllowedError"
                    ? "No passkey was used. Try again, or enter the code from your authenticator app."
                    : "Your browser couldn't use a passkey here. Enter the code from your authenticator app.");
                return;
            }

            form.elements.response.value = result.response;
            form.submit();
        } catch {
            say("Something went wrong. Try again, or enter the code from your authenticator app.");
        } finally {
            button.disabled = false;
        }
    });
}
