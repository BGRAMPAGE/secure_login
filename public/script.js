// ── Signup form validation ────────────────────────────────────────────────────
const signupForm = document.getElementById("signupForm");

if (signupForm) {
    const passwordInput = document.getElementById("password");
    const strengthBar = document.getElementById("strengthBar");
    const strengthLabel = document.getElementById("strengthLabel");

    function getPasswordStrength(pw) {
        let score = 0;
        if (pw.length >= 8)  score++;
        if (pw.length >= 12) score++;
        if (/[A-Z]/.test(pw)) score++;
        if (/[0-9]/.test(pw)) score++;
        if (/[^A-Za-z0-9]/.test(pw)) score++;
        return score;
    }

    const levels = [
        { label: "",          color: "transparent", width: "0%" },
        { label: "Very weak", color: "#f56565",     width: "20%" },
        { label: "Weak",      color: "#ed8936",     width: "40%" },
        { label: "Fair",      color: "#ecc94b",     width: "60%" },
        { label: "Strong",    color: "#48bb78",     width: "80%" },
        { label: "Very strong", color: "#38a169",   width: "100%" }
    ];

    if (passwordInput && strengthBar && strengthLabel) {
        passwordInput.addEventListener("input", () => {
            const score = getPasswordStrength(passwordInput.value);
            const level = levels[score] || levels[0];
            strengthBar.style.width = level.width;
            strengthBar.style.background = level.color;
            strengthLabel.textContent = passwordInput.value ? level.label : "";
            strengthLabel.style.color = level.color;
        });
    }

    signupForm.addEventListener("submit", function (e) {
        const email = document.getElementById("email").value;
        const password = document.getElementById("password").value;
        const confirmPassword = document.getElementById("confirmPassword").value;

        const emailPattern = /^[^ ]+@[^ ]+\.[a-z]{2,3}$/;
        if (!email.match(emailPattern)) {
            e.preventDefault();
            showFormError("Enter a valid email address.");
            return;
        }

        if (password.length < 8) {
            e.preventDefault();
            showFormError("Password must be at least 8 characters.");
            return;
        }

        if (password !== confirmPassword) {
            e.preventDefault();
            showFormError("Passwords do not match.");
            return;
        }
    });
}

function showFormError(msg) {
    const el = document.getElementById("formError");
    if (el) {
        el.textContent = msg;
        el.style.display = "flex";
    }
}

// ── OTP input: digits only, auto-submit at 6 chars ───────────────────────────
const otpInput = document.querySelector("input.otp-input");
if (otpInput) {
    otpInput.focus();

    otpInput.addEventListener("input", () => {
        otpInput.value = otpInput.value.replace(/\D/g, "").slice(0, 6);
        if (otpInput.value.length === 6) {
            otpInput.closest("form").submit();
        }
    });

    otpInput.addEventListener("keydown", (e) => {
        if (!/^\d$/.test(e.key) && !["Backspace", "Delete", "Tab", "ArrowLeft", "ArrowRight"].includes(e.key)) {
            e.preventDefault();
        }
    });
}

// ── Copy manual 2FA key ───────────────────────────────────────────────────────
const manualKeyBox = document.getElementById("manualKeyBox");
if (manualKeyBox) {
    manualKeyBox.addEventListener("click", () => {
        navigator.clipboard.writeText(manualKeyBox.dataset.key || manualKeyBox.textContent.trim())
            .then(() => {
                const orig = manualKeyBox.textContent;
                manualKeyBox.textContent = "✓ Copied!";
                setTimeout(() => { manualKeyBox.textContent = orig; }, 1500);
            })
            .catch(() => {});
    });
}

// ── Session timeout warning (shows 2 min before 15-min expiry) ───────────────
const banner = document.getElementById("session-banner");
if (banner) {
    const SESSION_MS = 15 * 60 * 1000;
    const WARN_BEFORE_MS = 2 * 60 * 1000;
    const warnAt = SESSION_MS - WARN_BEFORE_MS;
    let warned = false;

    setTimeout(() => {
        if (!warned) {
            warned = true;
            banner.style.display = "block";
            banner.textContent = "⚠️ Your session expires in 2 minutes. Save your work.";
        }
    }, warnAt);

    setTimeout(() => {
        banner.textContent = "🔒 Session expired. Redirecting to login...";
        setTimeout(() => { window.location.href = "/logout"; }, 2000);
    }, SESSION_MS);
}

// ── Auto-focus first input ────────────────────────────────────────────────────
const firstInput = document.querySelector("input:not([type=hidden]):not([type=checkbox])");
if (firstInput && !otpInput) firstInput.focus();
