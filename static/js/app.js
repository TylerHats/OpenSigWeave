(() => {
    const bootstrapEl = document.getElementById("osw-bootstrap");
    const bootstrap = bootstrapEl ? JSON.parse(bootstrapEl.textContent || "{}") : {};

    let userQuill = null;
    let domainQuill = null;
    let footerQuill = null;
    let adminQuill = null;

    const EDITOR_CONFIG = {
        personal: { rawId: "raw-html-editor", lockId: "user-quill-lock", getQuill: () => userQuill },
        domain: { rawId: "domain-raw-html-editor", lockId: "domain-quill-lock", getQuill: () => domainQuill },
        footer: { rawId: "footer-raw-html-editor", lockId: "footer-quill-lock", getQuill: () => footerQuill },
        admin: { rawId: "admin-raw-html-editor", lockId: "admin-quill-lock", getQuill: () => adminQuill },
    };

    function notify(msg, type = "success") {
        window.dispatchEvent(new CustomEvent("notify", { detail: { msg, type } }));
    }

    async function apiFetch(url, options = {}) {
        const method = (options.method || "GET").toUpperCase();
        const headers = new Headers(options.headers || {});
        if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
            headers.set("X-CSRF-Token", bootstrap.csrfToken || "");
        }
        return fetch(url, { ...options, headers });
    }

    function formatVarToken(key) {
        return `{{ ${key} }}`;
    }
    window.formatVarToken = formatVarToken;

    function buildPreviewSrcdoc(html, darkMode = false) {
        const bg = darkMode ? "#111827" : "#ffffff";
        const fg = darkMode ? "#f3f4f6" : "#111827";
        const link = darkMode ? "#93c5fd" : "#2563eb";
        return `<!DOCTYPE html><html><head><meta charset="utf-8"><style>body{margin:0;padding:16px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:14px;line-height:1.45;background:${bg};color:${fg};word-wrap:break-word;}a{color:${link};}img{max-width:100%;height:auto;}table{border-collapse:collapse;}</style></head><body>${html || ""}</body></html>`;
    }
    window.buildPreviewSrcdoc = buildPreviewSrcdoc;

    function getQuillHtml(q) {
        if (!q) return "";
        if (typeof q.getSemanticHTML === "function") {
            return q.getSemanticHTML();
        }
        return q.root.innerHTML;
    }

    function isRawLocked(rawId) {
        const el = document.getElementById(rawId);
        return Boolean(el && el.value.toLowerCase().includes("<table"));
    }

    function updateLockForTarget(target) {
        const cfg = EDITOR_CONFIG[target];
        if (!cfg) return;
        const lockEl = document.getElementById(cfg.lockId);
        if (!lockEl) return;
        if (isRawLocked(cfg.rawId)) {
            lockEl.classList.remove("hidden");
        } else {
            lockEl.classList.add("hidden");
        }
    }

    function setEditorContent(target, html) {
        const cfg = EDITOR_CONFIG[target];
        if (!cfg) return;
        const rawEl = document.getElementById(cfg.rawId);
        if (rawEl) rawEl.value = html || "";
        const q = cfg.getQuill();
        if (q && !isRawLocked(cfg.rawId)) {
            q.root.innerHTML = html || "";
        }
        updateLockForTarget(target);
    }

    function createQuill(selector, target, toolbarButtons) {
        const el = document.querySelector(selector);
        if (!el) return null;
        const q = new Quill(selector, {
            theme: "snow",
            modules: {
                toolbar: {
                    container: toolbarButtons,
                    handlers: {
                        image: () => window.dispatchEvent(new CustomEvent("open-image-picker", { detail: target })),
                    },
                },
            },
        });
        const cfg = EDITOR_CONFIG[target];
        q.on("text-change", (_d, _old, source) => {
            if (source === "user" && !isRawLocked(cfg.rawId)) {
                const rawEl = document.getElementById(cfg.rawId);
                if (rawEl) rawEl.value = getQuillHtml(q);
                updateLockForTarget(target);
            }
        });
        const rawEl = document.getElementById(cfg.rawId);
        if (rawEl) {
            rawEl.addEventListener("input", function () {
                if (!this.value.toLowerCase().includes("<table")) {
                    q.root.innerHTML = this.value;
                }
                updateLockForTarget(target);
            });
        }
        return q;
    }

    document.addEventListener("DOMContentLoaded", async () => {
        const fullToolbar = [
            ["bold", "italic", "underline"],
            [{ color: [] }, { background: [] }],
            [{ list: "ordered" }, { list: "bullet" }],
            ["link", "image"],
            ["clean"],
        ];

        userQuill = createQuill("#quill-editor", "personal", fullToolbar);
        domainQuill = createQuill("#domain-quill-editor", "domain", fullToolbar);
        footerQuill = createQuill("#footer-quill-editor", "footer", fullToolbar);

        if (userQuill && !bootstrap.canEdit) {
            userQuill.disable();
        }

        try {
            const res = await apiFetch("/api/my-signature");
            if (res.ok) {
                const data = await res.json();
                setEditorContent("personal", data.html_content || "");
            }
        } catch (_err) {
            // Keep empty editor on initial load failure.
        }
    });

    window.saveUserSignature = async function saveUserSignature() {
        const finalHtml = document.getElementById("raw-html-editor").value;
        const res = await apiFetch("/api/my-signature", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ html_content: finalHtml }),
        });
        if (res.ok) {
            const data = await res.json();
            setEditorContent("personal", data.html_content || "");
            notify("Signature saved successfully!");
        } else {
            let detail = "Failed to save signature.";
            try {
                const err = await res.json();
                if (err.detail) detail = err.detail;
            } catch (_e) {}
            notify(detail, "error");
        }
    };

    window.appShell = function appShell() {
        return {
            tab: "personal",
            adminSubTab: "domains",
            adminLoaded: false,
            refreshingProfile: false,
            profile: bootstrap.userData || {},
            customAttrs: bootstrap.customAttrs || [],
            defaultPreviewSrcdoc: buildPreviewSrcdoc(bootstrap.defaultTemplateHtml || "", false),
            get availableVariableTokens() {
                const base = [
                    { key: "first_name", label: "First Name" },
                    { key: "last_name", label: "Last Name" },
                    { key: "title", label: "Job Title" },
                    { key: "phone", label: "Phone" },
                    { key: "email", label: "Email" },
                    { key: "domain_name", label: "Domain" },
                ];
                const extra = (this.customAttrs || []).map((a) => ({ key: a.key, label: a.label || a.key }));
                return [...base, ...extra];
            },
            switchTab(nextTab) {
                this.tab = nextTab;
                if (nextTab === "admin" && !this.adminLoaded) {
                    this.adminLoaded = true;
                    window.dispatchEvent(new CustomEvent("admin-load-domains"));
                }
            },
            async copyVariable(key) {
                const token = `{{ ${key} }}`;
                try {
                    await navigator.clipboard.writeText(token);
                    notify(`Copied ${token}`);
                } catch (_err) {
                    notify(`Variable: ${token}`);
                }
            },
            async refreshProfile() {
                this.refreshingProfile = true;
                try {
                    const res = await apiFetch("/api/refresh-profile", { method: "POST" });
                    if (res.ok) {
                        const data = await res.json();
                        this.profile = data.variables || this.profile;
                        this.customAttrs = data.custom_attributes || this.customAttrs;
                        notify("Profile attributes refreshed from Authentik.");
                    } else {
                        notify("Failed to refresh profile.", "error");
                    }
                } finally {
                    this.refreshingProfile = false;
                }
            },
        };
    };

    window.domainManager = function domainManager() {
        return {
            domains: [],
            async fetchDomains() {
                const res = await apiFetch("/domains/");
                if (res.ok) {
                    this.domains = await res.json();
                } else {
                    notify("Failed to load domains.", "error");
                }
            },
        };
    };

    window.domainSettingsModal = function domainSettingsModal() {
        return {
            show: false,
            domain: null,
            allowOverrides: true,
            injectOnReplies: false,
            trimWhitespace: true,
            stripDeviceSignatures: false,
            footerEnabled: false,
            customAttributes: [],
            modalTab: "settings",
            userOverrides: [],
            revisions: [],
            newOverrideEmail: "",
            editingUserEmail: "",
            editingUserDisabled: false,
            editingUserSetByAdmin: true,
            open(domainData) {
                this.show = true;
                this.domain = domainData;
                this.allowOverrides = Boolean(domainData.allow_overrides);
                this.injectOnReplies = Boolean(domainData.inject_on_replies);
                this.trimWhitespace = Boolean(domainData.trim_whitespace);
                this.stripDeviceSignatures = Boolean(domainData.strip_device_signatures);
                this.footerEnabled = Boolean(domainData.footer_enabled);
                this.customAttributes = (domainData.custom_attributes || []).map((c) => ({ ...c }));
                this.modalTab = "settings";
                this.editingUserEmail = "";
                this.revisions = [];

                setTimeout(() => {
                    setEditorContent("domain", domainData.template_html || "");
                    setEditorContent("footer", domainData.footer_html || "");
                }, 40);

                if (!adminQuill) {
                    const compactToolbar = [
                        ["bold", "italic", "underline"],
                        [{ color: [] }, { background: [] }],
                        ["link", "image"],
                        ["clean"],
                    ];
                    adminQuill = createQuill("#admin-quill-editor", "admin", compactToolbar);
                }
            },
            onRestored(updatedDomain) {
                if (this.domain && updatedDomain && this.domain.id === updatedDomain.id) {
                    this.domain = updatedDomain;
                    this.footerEnabled = Boolean(updatedDomain.footer_enabled);
                    this.customAttributes = (updatedDomain.custom_attributes || []).map((c) => ({ ...c }));
                    setEditorContent("domain", updatedDomain.template_html || "");
                    setEditorContent("footer", updatedDomain.footer_html || "");
                    this.fetchRevisions();
                }
            },
            addCustomAttribute() {
                this.customAttributes.push({ key: "", authentik_attr: "", label: "" });
            },
            removeCustomAttribute(idx) {
                this.customAttributes.splice(idx, 1);
            },
            async saveDomainSettings() {
                const payload = {
                    is_active: this.domain.is_active,
                    allow_overrides: this.allowOverrides,
                    inject_on_replies: this.injectOnReplies,
                    trim_whitespace: this.trimWhitespace,
                    strip_device_signatures: this.stripDeviceSignatures,
                    template_html: document.getElementById("domain-raw-html-editor").value,
                    footer_enabled: this.footerEnabled,
                    footer_html: document.getElementById("footer-raw-html-editor").value,
                    custom_attributes: this.customAttributes.filter((c) => c.key.trim() || c.authentik_attr.trim()),
                };
                const res = await apiFetch(`/domains/${this.domain.id}`, {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(payload),
                });
                if (res.ok) {
                    notify("Settings saved!");
                    this.show = false;
                    window.dispatchEvent(new CustomEvent("domain-updated"));
                } else {
                    let detail = "Failed to save domain settings.";
                    try {
                        const err = await res.json();
                        if (err.detail) detail = err.detail;
                    } catch (_e) {}
                    notify(detail, "error");
                }
            },
            async fetchOverrides() {
                if (!this.domain) return;
                const res = await apiFetch(`/api/admin/overrides/${encodeURIComponent(this.domain.domain_name)}`);
                if (res.ok) {
                    this.userOverrides = await res.json();
                }
            },
            async fetchRevisions() {
                if (!this.domain) return;
                const res = await apiFetch(`/api/admin/domains/${this.domain.id}/revisions`);
                if (res.ok) {
                    this.revisions = await res.json();
                }
            },
            loadAdminEditor(email, directHtml = null, isDisabled = false, setByAdmin = true) {
                const cleanedEmail = (email || "").trim().toLowerCase();
                if (!cleanedEmail || !cleanedEmail.includes("@")) {
                    notify("Please enter a valid email address.", "error");
                    return;
                }
                if (this.domain && cleanedEmail.split("@")[1] !== this.domain.domain_name) {
                    notify(`Email must belong to @${this.domain.domain_name}.`, "error");
                    return;
                }
                this.editingUserEmail = cleanedEmail;
                if (directHtml !== null) {
                    setEditorContent("admin", directHtml);
                    this.editingUserDisabled = Boolean(isDisabled);
                    this.editingUserSetByAdmin = Boolean(setByAdmin);
                } else {
                    const existing = this.userOverrides.find((u) => u.user_email === cleanedEmail);
                    setEditorContent("admin", existing ? existing.html_content : "");
                    this.editingUserDisabled = existing ? Boolean(existing.is_disabled) : false;
                    this.editingUserSetByAdmin = existing ? Boolean(existing.set_by_admin) : true;
                }
            },
            async saveAdminOverride() {
                const finalHtml = document.getElementById("admin-raw-html-editor").value;
                const res = await apiFetch("/api/admin/overrides", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        user_email: this.editingUserEmail,
                        html_content: finalHtml,
                        is_disabled: this.editingUserDisabled,
                        set_by_admin: this.editingUserSetByAdmin,
                        domain_name: this.domain ? this.domain.domain_name : null,
                    }),
                });
                if (res.ok) {
                    notify(`Saved configuration for ${this.editingUserEmail}`);
                    this.editingUserEmail = "";
                    this.fetchOverrides();
                } else {
                    let detail = "Failed to save user override.";
                    try {
                        const err = await res.json();
                        if (err.detail) detail = err.detail;
                    } catch (_e) {}
                    notify(detail, "error");
                }
            },
        };
    };

    window.sanitizerModal = function sanitizerModal() {
        return {
            show: false,
            rawInput: "",
            targetEditor: "",
            loading: false,
            open(target, inputRef) {
                this.show = true;
                this.targetEditor = target;
                this.rawInput = "";
                setTimeout(() => {
                    if (inputRef) inputRef.focus();
                }, 80);
            },
            async submit() {
                if (!this.rawInput.trim()) return;
                this.loading = true;
                try {
                    const res = await apiFetch("/api/sanitize", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ html_content: this.rawInput }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        setEditorContent(this.targetEditor, data.html_content || "");
                        this.show = false;
                        notify("Signature successfully sanitized and imported!");
                    } else {
                        notify("Failed to sanitize HTML.", "error");
                    }
                } finally {
                    this.loading = false;
                }
            },
        };
    };

    window.previewModal = function previewModal() {
        return {
            show: false,
            loading: false,
            viewMode: "html",
            darkBg: false,
            mobileWidth: false,
            previewHtml: "",
            previewText: "",
            includesFooter: false,
            footerOnly: false,
            isDisabled: false,
            get iframeSrcdoc() {
                return buildPreviewSrcdoc(this.previewHtml || "<p style='color:#6b7280'>(Empty signature)</p>", this.darkBg);
            },
            async open(detail) {
                this.show = true;
                this.loading = true;
                this.viewMode = "html";
                try {
                    const res = await apiFetch("/api/preview", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            mode: detail.mode || "personal",
                            html_content: detail.html || "",
                            footer_enabled: detail.footerEnabled ?? null,
                            footer_html: detail.footerHtml ?? null,
                            domain_name: detail.domainName || null,
                            target_email: detail.targetEmail || null,
                            is_disabled: Boolean(detail.isDisabled),
                            custom_attributes: detail.customAttributes || null,
                        }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        this.previewHtml = data.html || "";
                        this.previewText = data.text || "";
                        this.includesFooter = Boolean(data.includes_footer);
                        this.footerOnly = Boolean(data.footer_only);
                        this.isDisabled = Boolean(data.is_disabled);
                    } else {
                        notify("Failed to render preview.", "error");
                        this.show = false;
                    }
                } finally {
                    this.loading = false;
                }
            },
        };
    };

    window.imagePickerModal = function imagePickerModal() {
        return {
            show: false,
            target: "personal",
            assets: [],
            externalUrl: "",
            async open(target) {
                this.target = target || "personal";
                this.externalUrl = "";
                this.show = true;
                const res = await apiFetch("/api/assets");
                if (res.ok) {
                    this.assets = await res.json();
                }
            },
            insertUrl(url, altText = "Logo") {
                const cleaned = (url || "").trim();
                if (!cleaned) return;
                if (!cleaned.startsWith("https://") && !cleaned.startsWith("/assets/")) {
                    notify("Please provide an https:// URL or select a hosted asset.", "error");
                    return;
                }
                const cfg = EDITOR_CONFIG[this.target];
                if (!cfg) return;
                const rawEl = document.getElementById(cfg.rawId);
                const q = cfg.getQuill();
                if (q && !isRawLocked(cfg.rawId)) {
                    const range = q.getSelection(true) || { index: q.getLength(), length: 0 };
                    q.insertEmbed(range.index, "image", cleaned, "user");
                    if (rawEl) rawEl.value = getQuillHtml(q);
                } else if (rawEl) {
                    const safeAlt = altText.replace(/["<>]/g, "");
                    rawEl.value += `\n<img src="${cleaned}" alt="${safeAlt}" style="max-width: 240px; height: auto;">`;
                }
                updateLockForTarget(this.target);
                this.show = false;
                notify("Image inserted!");
            },
        };
    };

    window.dryRunPanel = function dryRunPanel() {
        return {
            email: "",
            isReply: false,
            bypassCache: false,
            loading: false,
            result: null,
            viewMode: "html",
            darkBg: false,
            mobileWidth: false,
            get previewSrcdoc() {
                const html = this.result && this.result.html
                    ? this.result.html
                    : '<p style="color:#6b7280">(No signature injected)</p>';
                return buildPreviewSrcdoc(html, this.darkBg);
            },
            async run() {
                if (!this.email.trim()) {
                    notify("Enter an email address to test.", "error");
                    return;
                }
                this.loading = true;
                try {
                    const res = await apiFetch("/api/admin/dry-run", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            email: this.email,
                            is_reply: this.isReply,
                            bypass_cache: this.bypassCache,
                        }),
                    });
                    if (res.ok) {
                        this.result = await res.json();
                    } else {
                        let detail = "Dry-run lookup failed.";
                        try {
                            const err = await res.json();
                            if (err.detail) detail = err.detail;
                        } catch (_e) {}
                        notify(detail, "error");
                    }
                } finally {
                    this.loading = false;
                }
            },
        };
    };

    window.assetsPanel = function assetsPanel() {
        return {
            assets: [],
            uploading: false,
            async fetchAssets() {
                const res = await apiFetch("/api/assets");
                if (res.ok) {
                    this.assets = await res.json();
                }
            },
            async upload(event) {
                const file = event.target.files[0];
                if (!file) return;
                this.uploading = true;
                try {
                    const form = new FormData();
                    form.append("file", file);
                    const res = await apiFetch("/api/admin/assets", { method: "POST", body: form });
                    if (res.ok) {
                        notify("Image uploaded!");
                        await this.fetchAssets();
                    } else {
                        let detail = "Image upload failed.";
                        try {
                            const err = await res.json();
                            if (err.detail) detail = err.detail;
                        } catch (_e) {}
                        notify(detail, "error");
                    }
                } finally {
                    this.uploading = false;
                    event.target.value = "";
                }
            },
            async copyText(text, successMsg) {
                try {
                    await navigator.clipboard.writeText(text);
                    notify(successMsg);
                } catch (_err) {
                    notify(text);
                }
            },
        };
    };

    window.auditPanel = function auditPanel() {
        return {
            logs: [],
            async fetchLogs() {
                const res = await apiFetch("/api/admin/audit-logs?limit=100");
                if (res.ok) {
                    this.logs = await res.json();
                }
            },
        };
    };

    window.confirmModal = function confirmModal() {
        return {
            show: false,
            domain: null,
            action: "",
            targetId: null,
            title: "",
            message: "",
            destructive: false,
            open(detail) {
                this.show = true;
                this.action = detail.action;
                this.domain = detail.domain || null;
                this.targetId = detail.targetId || null;
                this.destructive = ["delete", "clear-user", "clear-admin", "delete-asset"].includes(this.action);

                if (this.action === "toggle") {
                    this.title = `${this.domain.is_active ? "Disable" : "Enable"} Domain?`;
                    this.message = `Are you sure you want to ${this.domain.is_active ? "disable" : "enable"} ${this.domain.domain_name}?`;
                } else if (this.action === "delete") {
                    this.title = "Delete Domain?";
                    this.message = `Delete ${this.domain.domain_name} and all user overrides for this domain permanently?`;
                } else if (this.action === "clear-user") {
                    this.title = "Clear Custom Signature?";
                    this.message = "Clear your custom signature and revert to the domain's default template?";
                } else if (this.action === "clear-admin") {
                    this.title = "Clear User Override?";
                    this.message = "Permanently delete this user's custom signature override?";
                } else if (this.action === "delete-asset") {
                    this.title = "Delete Hosted Asset?";
                    this.message = `Permanently delete "${detail.label}"? Any emails using its URL will stop loading it.`;
                } else if (this.action === "restore-revision") {
                    this.title = "Restore Template Revision?";
                    this.message = `Restore ${this.domain.domain_name} master template, footer, and custom attributes to revision (${detail.label})?`;
                }
            },
        };
    };

    window.addEventListener("submit-new-domain", async (e) => {
        const res = await apiFetch("/domains/", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ domain_name: e.detail, is_active: true }),
        });
        if (res.ok) {
            notify("Domain registered!");
            window.dispatchEvent(new CustomEvent("domain-updated"));
        } else {
            let detail = "Failed to register domain.";
            try {
                const err = await res.json();
                if (err.detail) detail = err.detail;
            } catch (_err) {}
            notify(detail, "error");
        }
    });

    window.addEventListener("confirm-action", async (e) => {
        const { domain, action, targetId } = e.detail;
        if (action === "toggle") {
            const res = await apiFetch(`/domains/${domain.id}`, {
                method: "PUT",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    is_active: !domain.is_active,
                    allow_overrides: domain.allow_overrides,
                    inject_on_replies: domain.inject_on_replies,
                    trim_whitespace: domain.trim_whitespace,
                    strip_device_signatures: domain.strip_device_signatures,
                    template_html: domain.template_html,
                    footer_enabled: domain.footer_enabled,
                    footer_html: domain.footer_html,
                    custom_attributes: domain.custom_attributes || [],
                }),
            });
            if (res.ok) {
                notify("Domain status updated.");
                window.dispatchEvent(new CustomEvent("domain-updated"));
            } else {
                notify("Failed to update domain status.", "error");
            }
        } else if (action === "delete") {
            const res = await apiFetch(`/domains/${domain.id}`, { method: "DELETE" });
            if (res.ok) {
                notify("Domain deleted.");
                window.dispatchEvent(new CustomEvent("domain-updated"));
            } else {
                notify("Failed to delete domain.", "error");
            }
        } else if (action === "clear-user") {
            const res = await apiFetch("/api/my-signature", { method: "DELETE" });
            if (res.ok) {
                setEditorContent("personal", "");
                notify("Signature cleared and reverted to domain default!");
            } else {
                let detail = "Failed to clear signature.";
                try {
                    const err = await res.json();
                    if (err.detail) detail = err.detail;
                } catch (_err) {}
                notify(detail, "error");
            }
        } else if (action === "clear-admin") {
            const res = await apiFetch(`/api/admin/overrides/${targetId}`, { method: "DELETE" });
            if (res.ok) {
                notify("User override deleted.");
                window.dispatchEvent(new CustomEvent("refresh-admin-overrides"));
            }
        } else if (action === "delete-asset") {
            const res = await apiFetch(`/api/admin/assets/${targetId}`, { method: "DELETE" });
            if (res.ok) {
                notify("Asset deleted.");
                window.dispatchEvent(new CustomEvent("assets-updated"));
            } else {
                notify("Failed to delete asset.", "error");
            }
        } else if (action === "restore-revision") {
            const res = await apiFetch(`/api/admin/domains/${domain.id}/revisions/${targetId}/restore`, { method: "POST" });
            if (res.ok) {
                const updated = await res.json();
                notify("Revision restored!");
                window.dispatchEvent(new CustomEvent("domain-updated"));
                window.dispatchEvent(new CustomEvent("domain-restored", { detail: updated }));
            } else {
                notify("Failed to restore revision.", "error");
            }
        }
    });
})();
