// Passkeys (ADR 0023): asks the browser to make or use one and posts its answer.
// The page works without this script: the code form does not need it.
(function () {
  "use strict";

  const form = document.querySelector("form[data-passkey]");
  if (!form) return;
  const button = form.querySelector("[data-passkey-start]");
  const note = form.querySelector("[data-passkey-note]");
  const supported =
    window.PublicKeyCredential &&
    PublicKeyCredential.parseCreationOptionsFromJSON &&
    PublicKeyCredential.parseRequestOptionsFromJSON;
  if (!supported) {
    button.disabled = true;
    note.textContent = "This browser cannot use passkeys here. Update it, or use another way.";
    return;
  }

  const options = JSON.parse(document.getElementById("passkey-options").textContent);

  function ask() {
    if (form.dataset.passkey === "create") {
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
        options.creation_options.publicKey
      );
      return navigator.credentials.create({ publicKey });
    }
    const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(
      options.request_options.publicKey
    );
    return navigator.credentials.get({ publicKey });
  }

  button.addEventListener("click", async function () {
    note.textContent = "";
    button.disabled = true;
    try {
      const credential = await ask();
      form.elements.credential.value = JSON.stringify(credential.toJSON());
      form.submit();
    } catch (error) {
      button.disabled = false;
      note.textContent =
        error.name === "InvalidStateError"
          ? "This device already has a passkey for your account."
          : "Nothing happened: it was cancelled or took too long. Try again.";
    }
  });
})();
