(() => {
    const storageKey = "ui_theme";
    const themes = ["system", "light", "dark"];

    function readTheme() {
        try {
            const theme = localStorage.getItem(storageKey);
            return themes.includes(theme) ? theme : "system";
        } catch {
            return "system";
        }
    }

    function applyTheme(theme) {
        document.documentElement.dataset.theme = theme;
        for (const control of document.querySelectorAll("[data-theme-control]")) {
            control.value = theme;
        }
    }

    applyTheme(readTheme());
    document.addEventListener("DOMContentLoaded", () => applyTheme(readTheme()));

    document.addEventListener("change", event => {
        if (!event.target.matches("[data-theme-control]") || !themes.includes(event.target.value)) {
            return;
        }
        const theme = event.target.value;
        try {
            localStorage.setItem(storageKey, theme);
        } catch {
            // The current page can still switch themes when storage is unavailable.
        }
        applyTheme(theme);
    });

    window.addEventListener("storage", event => {
        if (event.key === storageKey || event.key === null) {
            applyTheme(readTheme());
        }
    });

    // Explicitly initialize a control when Vue inserts the authenticated sidebar.
    window.dnsLogTheme = { sync: () => applyTheme(document.documentElement.dataset.theme) };
})();
