// Making and using a passkey. The broker writes the options and checks the answer; this only turns base64url into bytes and back.

function bytes(text) {
    const base64 = text.replace(/-/g, "+").replace(/_/g, "/");
    return Uint8Array.from(atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")), c => c.charCodeAt(0));
}

function text(buffer) {
    let binary = "";
    for (const b of new Uint8Array(buffer)) {
        binary += String.fromCharCode(b);
    }

    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function supported() {
    return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
}

// Returns { response } with the new credential as JSON, or { error } with the DOMException's name.
export async function create(optionsJson) {
    const options = JSON.parse(optionsJson);
    options.challenge = bytes(options.challenge);
    options.user.id = bytes(options.user.id);
    options.excludeCredentials = (options.excludeCredentials || []).map(c => ({ ...c, id: bytes(c.id) }));
    try {
        const credential = await navigator.credentials.create({ publicKey: options });
        const answer = credential.response;
        return {
            response: JSON.stringify({
                id: credential.id,
                rawId: text(credential.rawId),
                type: credential.type,
                response: {
                    attestationObject: text(answer.attestationObject),
                    clientDataJSON: text(answer.clientDataJSON),
                    transports: answer.getTransports ? answer.getTransports() : [],
                },
                clientExtensionResults: {},
            }),
        };
    } catch (error) {
        return { error: error.name || "Error" };
    }
}

// Using a passkey at sign-in. Returns { response } with the answer as JSON, or { error } with the DOMException's name.
export async function get(optionsJson) {
    const options = JSON.parse(optionsJson);
    options.challenge = bytes(options.challenge);
    options.allowCredentials = (options.allowCredentials || []).map(c => ({ ...c, id: bytes(c.id) }));
    try {
        const credential = await navigator.credentials.get({ publicKey: options });
        const answer = credential.response;
        return {
            response: JSON.stringify({
                id: credential.id,
                rawId: text(credential.rawId),
                type: credential.type,
                response: {
                    authenticatorData: text(answer.authenticatorData),
                    clientDataJSON: text(answer.clientDataJSON),
                    signature: text(answer.signature),
                    userHandle: answer.userHandle ? text(answer.userHandle) : null,
                },
                clientExtensionResults: {},
            }),
        };
    } catch (error) {
        return { error: error.name || "Error" };
    }
}
