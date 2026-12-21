/**
 * Standard base64 of `bytes`, using only what a browser provides.
 *
 * Node's `Buffer` does not exist in a browser, so code that runs in the page must not
 * use it. `btoa` exists in browsers and in Node.
 */
export function bytesToBase64(bytes: Uint8Array): string {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
}
