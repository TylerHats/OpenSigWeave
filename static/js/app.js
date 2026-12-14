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

    async function readErrorDetail(res, fallback) {
        try {
            const err = await res.json();
            if (err && err.detail) return String(err.detail);
        } catch (_e) {}
        return fallback;
    }

    function formatBytes(bytes) {
        const num = Number(bytes || 0);
        if (num >= 1024 * 1024) return `${(num / (1024 * 1024)).toFixed(1)} MB`;
        if (num >= 1024) return `${Math.round(num / 1024)} KB`;
        return `${num} B`;
    }
    window.formatBytes = formatBytes;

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

    function sanitizeHtmlForQuill(rawHtml) {
        const html = String(rawHtml || "");
        if (!html) return "";
        const doc = new DOMParser().parseFromString(html, "text/html");
        const blockedTags = new Set([
            "script", "style", "iframe", "object", "embed", "svg", "math",
            "form", "template", "noscript", "link", "meta", "base",
            "input", "textarea", "select", "button",
        ]);
        const safeStyleProp = (prop, val) => {
            const p = prop.trim().toLowerCase();
            const v = val.trim();
            if (!p || !v) return null;
            if (p === "position" || p === "behavior" || p === "-moz-binding") return null;
            if (v.includes("\\") || /(?:expression\s*\(|javascript\s*:|vbscript\s*:|data\s*:|url\s*\(|@import|behavior\s*:|-moz-binding\s*:)/i.test(v)) {
                return null;
            }
            return `${p}: ${v}`;
        };
        const cleanNode = (node) => {
            const children = Array.from(node.childNodes || []);
            for (const child of children) {
                if (child.nodeType === Node.COMMENT_NODE) {
                    child.remove();
                    continue;
                }
                if (child.nodeType !== Node.ELEMENT_NODE) continue;
                const tag = child.tagName.toLowerCase();
                if (blockedTags.has(tag)) {
                    child.remove();
                    continue;
                }
                for (const attr of Array.from(child.attributes)) {
                    const name = attr.name.toLowerCase();
                    const val = attr.value || "";
                    if (
                        name.startsWith("on")
                        || name.startsWith("x-")
                        || name.startsWith(":")
                        || name.startsWith("@")
                        || name === "srcdoc"
                        || name === "formaction"
                    ) {
                        child.removeAttribute(attr.name);
                        continue;
                    }
                    if (name === "href" || name === "src") {
                        const trimmed = val.trim();
                        const lower = trimmed.toLowerCase();
                        const isTemplate = /^\{\{[\s\S]*\}\}$/.test(trimmed) || /^(?:mailto|tel):\{\{/.test(lower);
                        const safeScheme = lower.startsWith("https://")
                            || lower.startsWith("http://")
                            || lower.startsWith("mailto:")
                            || lower.startsWith("tel:")
                            || trimmed.startsWith("/assets/");
                        if (!safeScheme && !isTemplate) {
                            child.removeAttribute(attr.name);
                        }
                    } else if (name === "style") {
                        const kept = val
                            .split(";")
                            .map((decl) => {
                                const idx = decl.indexOf(":");
                                if (idx === -1) return null;
                                return safeStyleProp(decl.slice(0, idx), decl.slice(idx + 1));
                            })
                            .filter(Boolean);
                        if (kept.length > 0) child.setAttribute("style", kept.join("; "));
                        else child.removeAttribute("style");
                    }
                }
                cleanNode(child);
            }
        };
        cleanNode(doc.body);
        return doc.body.innerHTML;
    }

    function loadSafeHtmlIntoQuill(q, rawHtml) {
        if (!q) return;
        const safeHtml = sanitizeHtmlForQuill(rawHtml);
        if (!safeHtml) {
            q.setText("", "silent");
            return;
        }
        const delta = q.clipboard.convert({ html: safeHtml });
        q.setContents(delta, "silent");
    }

    function getQuillHtml(q) {
        if (!q) return "";
        const html = typeof q.getSemanticHTML === "function" ? q.getSemanticHTML() : "";
        return html.replace(/\{\{[^<>{}]*\}\}/g, (tok) =>
            tok.replace(/(?:&nbsp;|&#0*160;|&#x0*a0;|\u00a0)/gi, " ")
        );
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
            loadSafeHtmlIntoQuill(q, html || "");
        }
        updateLockForTarget(target);
    }

    function insertImageUrlIntoTarget(target, url, altText = "Logo") {
        const cleaned = (url || "").trim();
        if (!cleaned) return false;
        if (!cleaned.startsWith("https://") && !cleaned.startsWith("/assets/")) {
            notify("Please provide an https:// URL or select a hosted asset.", "error");
            return false;
        }
        const cfg = EDITOR_CONFIG[target];
        if (!cfg) return false;
        const rawEl = document.getElementById(cfg.rawId);
        const q = cfg.getQuill();
        if (q && !isRawLocked(cfg.rawId)) {
            const range = q.getSelection(true) || { index: q.getLength(), length: 0 };
            q.insertEmbed(range.index, "image", cleaned, "user");
            if (rawEl) rawEl.value = getQuillHtml(q);
        } else if (rawEl) {
            const safeAlt = String(altText || "Logo").replace(/["<>]/g, "");
            rawEl.value += `\n<img src="${cleaned}" alt="${safeAlt}" style="max-width: 240px; height: auto;">`;
        }
        updateLockForTarget(target);
        notify("Image inserted!");
        return true;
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
                        image: () => {
                            window.dispatchEvent(new CustomEvent("open-image-picker", { detail: { target } }));
                        },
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
                    loadSafeHtmlIntoQuill(q, this.value);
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

        const initialEmail = bootstrap.activeTargetEmail || bootstrap.userEmail || "";
        try {
            const res = await apiFetch(`/api/my-signature${initialEmail ? `?email=${encodeURIComponent(initialEmail)}` : ""}`);
            if (res.ok) {
                const data = await res.json();
                setEditorContent("personal", data.html_content || "");
                window.dispatchEvent(new CustomEvent("signature-state-loaded", { detail: data }));
            }
        } catch (_err) {
            // Keep initial bootstrap state if offline.
        }
    });

    async function runTemplateLint(payload) {
        const res = await apiFetch("/api/lint-template", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
        });
        if (!res.ok) {
            return null;
        }
        return res.json();
    }

    function appShell() {
        return {
            tab: "personal",
            adminSubTab: "domains",
            adminLoaded: false,
            refreshingProfile: false,
            isGlobalAdmin: Boolean(bootstrap.isGlobalAdmin),
            isAnyAdmin: Boolean(bootstrap.isAnyAdmin),
            canViewAuditLog: Boolean(bootstrap.canViewAuditLog),
            branding: bootstrap.branding || {
                has_logo: false,
                has_favicon: false,
                logo_version: 0,
                favicon_version: 0,
                app_name: "OpenSigWeave",
                app_color: "#60a5fa",
            },
            manageableEmails: bootstrap.manageableEmails || [],
            userEmail: bootstrap.userEmail || "",
            activeTargetEmail: bootstrap.activeTargetEmail || bootstrap.userEmail || "",
            get activeTargetDomain() {
                const parts = (this.activeTargetEmail || "").split("@");
                return parts.length === 2 ? parts[1] : "";
            },
            get isViewingPrimaryEmail() {
                return (this.activeTargetEmail || "").trim().toLowerCase() === (this.userEmail || "").trim().toLowerCase();
            },
            get profileBadgeLabel() {
                if (this.profileSource === "local") return "Local";
                if (this.profileSource === "authentik") return "Authentik";
                return "Unverified";
            },
            get profileDisplayName() {
                const full = `${this.profile.first_name || ""} ${this.profile.last_name || ""}`.trim();
                return full || "Not Set";
            },
            get logoUrl() {
                return this.branding.has_logo ? `/branding/logo.png?v=${this.branding.logo_version || 0}` : "";
            },
            get brandTitleStyle() {
                return `color: ${this.branding.app_color || "#60a5fa"}`;
            },
            get profileBadgeClass() {
                if (this.profileSource === "local") return "bg-amber-900/50 text-amber-200 border-amber-700/70";
                if (this.profileSource === "authentik") return "bg-blue-900/50 text-blue-200 border-blue-700/70";
                return "bg-gray-900 text-gray-300 border-gray-700";
            },
            canEdit: Boolean(bootstrap.canEdit),
            lockReason: bootstrap.lockReason || "",
            canUploadPersonalAssets: Boolean(bootstrap.canUploadPersonalAssets),
            profile: bootstrap.userData || {},
            customAttrs: bootstrap.customAttrs || [],
            profileSource: bootstrap.profileSource || "authentik",
            authentikStatus: bootstrap.authentikStatus || "session",
            localProfileEditable: Boolean(bootstrap.localProfileEditable),
            hasLocalProfile: Boolean(bootstrap.hasLocalProfile),
            localProfileInactive: Boolean(bootstrap.localProfileInactive),
            localProfile: bootstrap.localProfile || { exists: false, first_name: "", last_name: "", title: "", phone: "", custom_attributes: {} },
            localProfileModalOpen: false,
            localProfileSaving: false,
            localProfileForm: { first_name: "", last_name: "", title: "", phone: "", custom_attributes: {} },
            personalLintReport: null,
            defaultPreviewSrcdoc: buildPreviewSrcdoc(bootstrap.defaultTemplateHtml || "", false),
            defaultIncludesFooter: Boolean(bootstrap.defaultIncludesFooter),

            syncDefaultPreviewIframe() {
                const iframe = document.getElementById("default-preview-iframe");
                if (iframe) {
                    iframe.srcdoc = this.defaultPreviewSrcdoc;
                }
            },

            formatVarToken(key) {
                return formatVarToken(key);
            },

            init() {
                this.syncDefaultPreviewIframe();
                window.addEventListener("signature-state-loaded", (e) => {
                    this.applySignatureState(e.detail);
                });
                window.addEventListener("branding-updated", (e) => {
                    if (e.detail) {
                        this.branding = e.detail;
                        document.title = e.detail.app_name || "OpenSigWeave";
                        const favEl = document.getElementById("osw-favicon");
                        if (favEl) {
                            if (e.detail.has_favicon) {
                                favEl.removeAttribute("disabled");
                                favEl.setAttribute("href", `/branding/favicon.ico?v=${e.detail.favicon_version || Date.now()}`);
                            } else {
                                favEl.setAttribute("disabled", "disabled");
                                favEl.setAttribute("href", "");
                            }
                        }
                    }
                });
                window.addEventListener("settings-updated", (e) => {
                    if (e.detail && typeof e.detail.domain_admin_audit_log_enabled === "boolean") {
                        this.canViewAuditLog = this.isGlobalAdmin || e.detail.domain_admin_audit_log_enabled;
                    }
                });
                window.addEventListener("insert-asset-to-personal", (e) => {
                    const asset = e.detail;
                    if (asset && asset.public_url) {
                        if (!this.canEdit) {
                            notify("Editing is currently disabled for this signature.", "error");
                            return;
                        }
                        insertImageUrlIntoTarget("personal", asset.public_url, asset.original_name);
                    }
                });
                window.addEventListener("personal-quota-updated", (e) => {
                    if (e.detail && typeof e.detail.can_upload_personal === "boolean") {
                        this.canUploadPersonalAssets = e.detail.can_upload_personal;
                    }
                });
            },

            applySignatureState(data) {
                if (!data) return;
                this.activeTargetEmail = data.target_email || this.activeTargetEmail;
                if (typeof data.can_edit === "boolean") this.canEdit = Boolean(data.can_edit);
                if (typeof data.lock_reason === "string") this.lockReason = data.lock_reason;
                this.profile = data.variables || this.profile;
                this.customAttrs = data.custom_attributes || this.customAttrs;
                if (data.profile_source) this.profileSource = data.profile_source;
                if (data.authentik_status || data.status) this.authentikStatus = data.authentik_status || data.status;
                if (typeof data.local_profile_editable === "boolean") this.localProfileEditable = data.local_profile_editable;
                if (typeof data.has_local_profile === "boolean") this.hasLocalProfile = data.has_local_profile;
                if (typeof data.local_profile_inactive === "boolean") this.localProfileInactive = data.local_profile_inactive;
                if (data.local_profile) this.localProfile = data.local_profile;
                if (data.default_template_html !== undefined) {
                    this.defaultPreviewSrcdoc = buildPreviewSrcdoc(data.default_template_html || "", false);
                    this.defaultIncludesFooter = Boolean(data.default_includes_footer);
                    this.syncDefaultPreviewIframe();
                }
                if (userQuill) {
                    if (this.canEdit) userQuill.enable();
                    else userQuill.disable();
                }
            },

            async switchTargetEmail(nextEmail) {
                if (!nextEmail) return;
                this.personalLintReport = null;
                const res = await apiFetch(`/api/my-signature?email=${encodeURIComponent(nextEmail)}`);
                if (res.ok) {
                    const data = await res.json();
                    this.applySignatureState(data);
                    setEditorContent("personal", data.html_content || "");
                    window.dispatchEvent(new CustomEvent("signature-target-changed", { detail: data.target_email }));
                } else {
                    notify(await readErrorDetail(res, "Failed to switch target email."), "error");
                }
            },

            openPersonalClearConfirm() {
                this.$dispatch("open-confirm", { action: "clear-user", targetEmail: this.activeTargetEmail });
            },

            openPersonalImagePicker() {
                this.$dispatch("open-image-picker", {
                    target: "personal",
                    domainName: this.activeTargetDomain,
                    canUploadPersonal: this.canUploadPersonalAssets,
                });
            },

            openPersonalPreview() {
                const rawEl = document.getElementById("raw-html-editor");
                this.$dispatch("open-preview", {
                    mode: "personal",
                    html: rawEl ? rawEl.value : "",
                    targetEmail: this.activeTargetEmail,
                });
            },

            dismissPersonalLint() {
                this.personalLintReport = null;
            },

            async checkPersonalTemplateLint() {
                const rawEl = document.getElementById("raw-html-editor");
                const html = rawEl ? rawEl.value : "";
                const report = await runTemplateLint({
                    template_html: html,
                    domain_name: this.activeTargetDomain || null,
                });
                this.personalLintReport = report;
                if (report && report.ok) {
                    notify("Template syntax and variable checks passed!");
                }
                return report;
            },

            async saveActiveUserSignature(forceSave = false) {
                const rawEl = document.getElementById("raw-html-editor");
                const finalHtml = rawEl ? rawEl.value : "";
                if (!forceSave && (finalHtml.includes("{{") || finalHtml.includes("}}"))) {
                    const report = await this.checkPersonalTemplateLint();
                    if (report && (report.has_errors || report.has_warnings)) {
                        notify("Template issues detected — review the notice below or click Save Anyway.", "error");
                        return;
                    }
                }
                this.personalLintReport = null;
                const res = await apiFetch("/api/my-signature", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        html_content: finalHtml,
                        target_email: this.activeTargetEmail,
                    }),
                });
                if (res.ok) {
                    const data = await res.json();
                    setEditorContent("personal", data.html_content || "");
                    notify("Signature saved successfully!");
                } else {
                    notify(await readErrorDetail(res, "Failed to save signature."), "error");
                }
            },

            async saveActiveUserSignatureForced() {
                await this.saveActiveUserSignature(true);
            },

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
                    this.switchAdminSubTab(this.adminSubTab || "domains");
                } else if (nextTab === "personal") {
                    this.switchTargetEmail(this.activeTargetEmail);
                    window.dispatchEvent(new CustomEvent("personal-assets-refresh"));
                }
            },

            switchAdminSubTab(sub) {
                this.adminSubTab = sub;
                if (sub === "domains") window.dispatchEvent(new CustomEvent("admin-load-domains"));
                else if (sub === "assets") window.dispatchEvent(new CustomEvent("admin-load-assets"));
                else if (sub === "audit") window.dispatchEvent(new CustomEvent("admin-load-audit"));
                else if (sub === "access") window.dispatchEvent(new CustomEvent("admin-load-access"));
                else if (sub === "branding") window.dispatchEvent(new CustomEvent("admin-load-branding"));
                else if (sub === "backups") window.dispatchEvent(new CustomEvent("admin-load-backups"));
                else if (sub === "updates") window.dispatchEvent(new CustomEvent("admin-load-updates"));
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
                    const res = await apiFetch("/api/refresh-profile", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ target_email: this.activeTargetEmail }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        this.applySignatureState(data);
                        notify(data.profile_source === "local" ? "Loaded local fallback profile attributes." : "Profile attributes refreshed from Authentik.");
                    } else {
                        notify("Failed to refresh profile.", "error");
                    }
                } finally {
                    this.refreshingProfile = false;
                }
            },

            openLocalProfileModal() {
                const src = (this.localProfile && this.localProfile.exists) ? this.localProfile : {};
                const customMap = {};
                for (const attr of (this.customAttrs || [])) {
                    customMap[attr.key] = (src.custom_attributes && src.custom_attributes[attr.key] !== undefined)
                        ? src.custom_attributes[attr.key]
                        : (this.profile[attr.key] || "");
                }
                this.localProfileForm = {
                    first_name: src.exists ? (src.first_name || "") : "",
                    last_name: src.exists ? (src.last_name || "") : "",
                    title: src.exists ? (src.title || "") : (this.profile.title || ""),
                    phone: src.exists ? (src.phone || "") : (this.profile.phone || ""),
                    custom_attributes: customMap,
                };
                this.localProfileModalOpen = true;
            },

            async saveLocalProfile() {
                this.localProfileSaving = true;
                try {
                    const res = await apiFetch("/api/local-profile", {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            target_email: this.activeTargetEmail,
                            first_name: this.localProfileForm.first_name || "",
                            last_name: this.localProfileForm.last_name || "",
                            title: this.localProfileForm.title || "",
                            phone: this.localProfileForm.phone || "",
                            custom_attributes: this.localProfileForm.custom_attributes || {},
                        }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        this.applySignatureState(data);
                        this.localProfileModalOpen = false;
                        notify("Local fallback profile saved!");
                    } else {
                        notify(await readErrorDetail(res, "Failed to save local profile."), "error");
                    }
                } finally {
                    this.localProfileSaving = false;
                }
            },

            async clearLocalProfile() {
                this.localProfileSaving = true;
                try {
                    const res = await apiFetch(`/api/local-profile?email=${encodeURIComponent(this.activeTargetEmail)}`, {
                        method: "DELETE",
                    });
                    if (res.ok) {
                        const data = await res.json();
                        this.applySignatureState(data);
                        this.localProfileModalOpen = false;
                        notify("Local profile cleared.");
                    } else {
                        notify(await readErrorDetail(res, "Failed to clear local profile."), "error");
                    }
                } finally {
                    this.localProfileSaving = false;
                }
            },
            openPersonalGuide() {
                this.$dispatch("open-guide");
            },
            openPersonalSanitizer() {
                this.$dispatch("open-sanitizer", "personal");
            },
            closeLocalProfileModal() {
                this.localProfileModalOpen = false;
            },
            emailOptionLabel(item) {
                return item.is_primary ? `${item.email} (Primary)` : `${item.email} (Delegated)`;
            },
            customAttrLabel(attr) {
                return `${attr.label}:`;
            },
            customAttrInputLabel(attr) {
                return `${attr.label} ({{ ${attr.key} }})`;
            },
            customAttrValue(key) {
                return (this.localProfileForm.custom_attributes && this.localProfileForm.custom_attributes[key]) || "";
            },
            setCustomAttrValue(key, val) {
                if (!this.localProfileForm.custom_attributes) {
                    this.localProfileForm.custom_attributes = {};
                }
                this.localProfileForm.custom_attributes[key] = val;
            },
            selectPersonalTab() {
                this.switchTab("personal");
            },
            selectAdminTab() {
                this.switchTab("admin");
            },
        };
    }

    function toastManager() {
        return {
            toasts: [],
            pushToast(detail) {
                const item = {
                    id: Date.now() + Math.random(),
                    msg: (detail && detail.msg) || "",
                    type: (detail && detail.type) || "success",
                };
                this.toasts.push(item);
                setTimeout(() => {
                    this.toasts.shift();
                }, 3200);
            },
        };
    }

    function rawHtmlToggle() {
        return {
            showHtml: false,
            toggle() {
                this.showHtml = !this.showHtml;
            },
        };
    }

    function editorGuideModal() {
        return {
            show: false,
            open() {
                this.show = true;
            },
            close() {
                this.show = false;
            },
        };
    }

    function addDomainModal() {
        return {
            show: false,
            domainName: "",
            open() {
                this.show = true;
                this.domainName = "";
                setTimeout(() => {
                    if (this.$refs.domainInput) this.$refs.domainInput.focus();
                }, 100);
            },
            close() {
                this.show = false;
            },
            submit() {
                this.$dispatch("submit-new-domain", this.domainName);
                this.show = false;
            },
        };
    }

    function personalAssetsPanel() {
        return {
            personalAssets: [],
            quotaLimits: { max_file_bytes: 1048576, max_count_per_user: 0, max_user_total_bytes: 10485760 },
            personalUsage: { count: 0, used_bytes: 0 },
            canUpload: Boolean(bootstrap.canUploadPersonalAssets),
            exempt: Boolean(bootstrap.isGlobalAdmin),
            uploading: false,
            async init() {
                await this.load();
            },
            get quotaSummaryText() {
                if (this.exempt) return `Used: ${formatBytes(this.personalUsage.used_bytes)} (Global Admin exempt)`;
                const countPart = this.quotaLimits.max_count_per_user > 0
                    ? `${this.personalUsage.count}/${this.quotaLimits.max_count_per_user} files • `
                    : `${this.personalUsage.count} files • `;
                return `${countPart}${formatBytes(this.personalUsage.used_bytes)} / ${formatBytes(this.quotaLimits.max_user_total_bytes)}`;
            },
            get uploadTitle() {
                return this.canUpload
                    ? "Upload a personal signature image"
                    : "Uploads locked while all accessible signatures prohibit custom edits";
            },
            assetMetaText(asset) {
                const dims = asset.width && asset.height ? `${asset.width}×${asset.height} • ` : "";
                return `${dims}${Math.round(asset.size_bytes / 1024)} KB`;
            },
            triggerUploadPicker() {
                if (this.$refs.personalFileInput) this.$refs.personalFileInput.click();
            },
            insertAsset(asset) {
                this.$dispatch("insert-asset-to-personal", asset);
            },
            openEditor(asset) {
                this.$dispatch("open-image-editor", asset);
            },
            confirmDeleteAsset(asset) {
                this.$dispatch("open-confirm", { action: "delete-asset", targetId: asset.id, label: asset.original_name });
            },
            async load(targetEmail = null) {
                const activeEmail = targetEmail || bootstrap.activeTargetEmail || bootstrap.userEmail || "";
                const domPart = activeEmail.includes("@") ? activeEmail.split("@")[1] : "";
                const [assetsRes, quotaRes] = await Promise.all([
                    apiFetch(`/api/assets?context=personal${domPart ? `&domain_name=${encodeURIComponent(domPart)}` : ""}`),
                    apiFetch("/api/assets/quota-status"),
                ]);
                if (assetsRes.ok) {
                    const allVisible = await assetsRes.json();
                    this.personalAssets = allVisible.filter((a) => a.scope === "personal");
                }
                if (quotaRes.ok) {
                    const q = await quotaRes.json();
                    this.quotaLimits = q.limits || this.quotaLimits;
                    this.personalUsage = q.personal || this.personalUsage;
                    this.canUpload = Boolean(q.can_upload_personal);
                    this.exempt = Boolean(q.exempt_from_limits);
                    window.dispatchEvent(new CustomEvent("personal-quota-updated", { detail: q }));
                }
            },
            async upload(event) {
                const file = event.target.files[0];
                if (!file) return;
                this.uploading = true;
                try {
                    const form = new FormData();
                    form.append("file", file);
                    const res = await apiFetch("/api/assets/personal", { method: "POST", body: form });
                    if (res.ok) {
                        notify("Personal image uploaded!");
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                    } else {
                        notify(await readErrorDetail(res, "Image upload failed."), "error");
                    }
                } finally {
                    this.uploading = false;
                    event.target.value = "";
                }
            },
        };
    };

    function domainManager() {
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
            openAddDomain() {
                this.$dispatch("open-add-domain");
            },
            toggleDomainStatus(domain) {
                this.$dispatch("open-confirm", { domain, action: "toggle" });
            },
            openDomainSettings(domain) {
                this.$dispatch("open-domain-settings", domain);
            },
            deleteDomainConfirm(domain) {
                this.$dispatch("open-confirm", { domain, action: "delete" });
            },
        };
    }

    function domainSettingsModal() {
        return {
            show: false,
            domain: null,
            allowOverrides: true,
            injectOnReplies: false,
            trimWhitespace: true,
            stripDeviceSignatures: false,
            embedInlineImages: false,
            footerEnabled: false,
            customAttributes: [],
            modalTab: "settings",
            userOverrides: [],
            revisions: [],
            newOverrideEmail: "",
            editingUserEmail: "",
            editingUserDisabled: false,
            editingUserSetByAdmin: true,
            domainLintReport: null,
            overrideLintReport: null,
            get currentDomainName() {
                return this.domain ? this.domain.domain_name : "";
            },
            get newOverridePlaceholder() {
                return `user@${this.domain ? this.domain.domain_name : "domain.com"}`;
            },
            close() {
                this.show = false;
            },
            switchModalTab(tabName) {
                this.modalTab = tabName;
                if (tabName === "users") this.fetchOverrides();
                else if (tabName === "revisions") this.fetchRevisions();
            },
            open(domainData) {
                this.show = true;
                this.domain = domainData;
                this.allowOverrides = Boolean(domainData.allow_overrides);
                this.injectOnReplies = Boolean(domainData.inject_on_replies);
                this.trimWhitespace = Boolean(domainData.trim_whitespace);
                this.stripDeviceSignatures = Boolean(domainData.strip_device_signatures);
                this.embedInlineImages = Boolean(domainData.embed_inline_images);
                this.footerEnabled = Boolean(domainData.footer_enabled);
                this.customAttributes = (domainData.custom_attributes || []).map((c) => ({ ...c }));
                this.modalTab = "settings";
                this.editingUserEmail = "";
                this.revisions = [];
                this.domainLintReport = null;
                this.overrideLintReport = null;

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
                    this.embedInlineImages = Boolean(updatedDomain.embed_inline_images);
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
            openGuide() {
                this.$dispatch("open-guide");
            },
            openDomainImagePicker() {
                this.$dispatch("open-image-picker", {
                    target: "domain",
                    context: "admin",
                    domainName: this.domain ? this.domain.domain_name : "",
                });
            },
            openDomainSanitizer() {
                this.$dispatch("open-sanitizer", "domain");
            },
            openDomainPreview() {
                const tplEl = document.getElementById("domain-raw-html-editor");
                const ftrEl = document.getElementById("footer-raw-html-editor");
                this.$dispatch("open-preview", {
                    mode: "domain",
                    html: tplEl ? tplEl.value : "",
                    footerEnabled: this.footerEnabled,
                    footerHtml: ftrEl ? ftrEl.value : "",
                    domainName: this.domain ? this.domain.domain_name : "",
                    customAttributes: this.customAttributes.filter((c) => c.key.trim() || c.authentik_attr.trim()),
                });
            },
            openFooterImagePicker() {
                this.$dispatch("open-image-picker", {
                    target: "footer",
                    context: "admin",
                    domainName: this.domain ? this.domain.domain_name : "",
                });
            },
            openFooterSanitizer() {
                this.$dispatch("open-sanitizer", "footer");
            },
            openFooterPreview() {
                const tplEl = document.getElementById("domain-raw-html-editor");
                const ftrEl = document.getElementById("footer-raw-html-editor");
                this.$dispatch("open-preview", {
                    mode: "footer",
                    html: tplEl ? tplEl.value : "",
                    footerHtml: ftrEl ? ftrEl.value : "",
                    domainName: this.domain ? this.domain.domain_name : "",
                    customAttributes: this.customAttributes.filter((c) => c.key.trim() || c.authentik_attr.trim()),
                });
            },
            openAdminImagePicker() {
                this.$dispatch("open-image-picker", {
                    target: "admin",
                    context: "admin",
                    domainName: this.domain ? this.domain.domain_name : "",
                });
            },
            openAdminSanitizer() {
                this.$dispatch("open-sanitizer", "admin");
            },
            openAdminUserPreview() {
                const rawEl = document.getElementById("admin-raw-html-editor");
                this.$dispatch("open-preview", {
                    mode: "admin_user",
                    html: rawEl ? rawEl.value : "",
                    targetEmail: this.editingUserEmail,
                    domainName: this.domain ? this.domain.domain_name : "",
                    isDisabled: this.editingUserDisabled,
                });
            },
            dismissDomainLint() {
                this.domainLintReport = null;
            },
            dismissOverrideLint() {
                this.overrideLintReport = null;
            },
            async checkDomainTemplateLint() {
                const tplEl = document.getElementById("domain-raw-html-editor");
                const ftrEl = document.getElementById("footer-raw-html-editor");
                const report = await runTemplateLint({
                    template_html: tplEl ? tplEl.value : "",
                    footer_html: ftrEl ? ftrEl.value : "",
                    footer_enabled: this.footerEnabled,
                    domain_name: this.domain ? this.domain.domain_name : null,
                    custom_attributes: this.customAttributes.filter((c) => c.key.trim() || c.authentik_attr.trim()),
                });
                this.domainLintReport = report;
                if (report && report.ok) {
                    notify("Template syntax and attribute checks passed!");
                }
                return report;
            },
            async saveDomainSettings(forceSave = false) {
                const tplEl = document.getElementById("domain-raw-html-editor");
                const ftrEl = document.getElementById("footer-raw-html-editor");
                const tplHtml = tplEl ? tplEl.value : "";
                const ftrHtml = ftrEl ? ftrEl.value : "";
                if (!forceSave && (tplHtml.includes("{{") || tplHtml.includes("}}") || (this.footerEnabled && (ftrHtml.includes("{{") || ftrHtml.includes("}}"))))) {
                    const report = await this.checkDomainTemplateLint();
                    if (report && (report.has_errors || report.has_warnings)) {
                        notify("Template issues detected — review the notice below or click Save Anyway.", "error");
                        return;
                    }
                }
                this.domainLintReport = null;
                const payload = {
                    is_active: this.domain.is_active,
                    allow_overrides: this.allowOverrides,
                    inject_on_replies: this.injectOnReplies,
                    trim_whitespace: this.trimWhitespace,
                    strip_device_signatures: this.stripDeviceSignatures,
                    embed_inline_images: this.embedInlineImages,
                    template_html: tplHtml,
                    footer_enabled: this.footerEnabled,
                    footer_html: ftrHtml,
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
                    notify(await readErrorDetail(res, "Failed to save domain settings."), "error");
                }
            },
            async saveDomainSettingsForced() {
                await this.saveDomainSettings(true);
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
            loadNewAdminOverride() {
                this.loadAdminEditor(this.newOverrideEmail);
            },
            editOverrideRow(ov) {
                this.loadAdminEditor(ov.user_email, ov.html_content, ov.is_disabled, ov.set_by_admin);
            },
            clearOverrideRow(ov) {
                this.$dispatch("open-confirm", { action: "clear-admin", targetId: ov.id });
            },
            cancelAdminOverride() {
                this.editingUserEmail = "";
                this.overrideLintReport = null;
            },
            previewRevision(rev) {
                this.$dispatch("open-preview", {
                    mode: "domain",
                    html: rev.template_html,
                    footerEnabled: rev.footer_enabled,
                    footerHtml: rev.footer_html,
                    domainName: this.domain ? this.domain.domain_name : "",
                    customAttributes: rev.custom_attributes,
                });
            },
            restoreRevisionConfirm(rev) {
                this.$dispatch("open-confirm", {
                    action: "restore-revision",
                    domain: this.domain,
                    targetId: rev.id,
                    label: rev.created_at,
                });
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
                this.overrideLintReport = null;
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
            async saveAdminOverride(forceSave = false) {
                const rawEl = document.getElementById("admin-raw-html-editor");
                const finalHtml = rawEl ? rawEl.value : "";
                if (!forceSave && !this.editingUserDisabled && (finalHtml.includes("{{") || finalHtml.includes("}}"))) {
                    const report = await runTemplateLint({
                        template_html: finalHtml,
                        domain_name: this.domain ? this.domain.domain_name : null,
                        custom_attributes: this.customAttributes.filter((c) => c.key.trim() || c.authentik_attr.trim()),
                    });
                    if (report && (report.has_errors || report.has_warnings)) {
                        this.overrideLintReport = report;
                        notify("Override template issues detected — review below or click Save Anyway.", "error");
                        return;
                    }
                }
                this.overrideLintReport = null;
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
                    notify(await readErrorDetail(res, "Failed to save user override."), "error");
                }
            },
            async saveAdminOverrideForced() {
                await this.saveAdminOverride(true);
            },
        };
    }

    function sanitizerModal() {
        return {
            show: false,
            rawInput: "",
            targetEditor: "",
            loading: false,
            close() {
                this.show = false;
            },
            open(target) {
                this.show = true;
                this.targetEditor = target;
                this.rawInput = "";
                setTimeout(() => {
                    if (this.$refs.sanitizerInput) this.$refs.sanitizerInput.focus();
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
    }

    function previewModal() {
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
            get footerNoteText() {
                return this.footerOnly
                    ? "Note: Showing the domain-wide footer only (managed by your administrator)."
                    : "Note: The footer below the signature is a domain-wide setting managed by your administrator.";
            },
            get darkBgLabel() {
                return this.darkBg ? "Light Bg" : "Dark Bg";
            },
            get widthToggleLabel() {
                return this.mobileWidth ? "Desktop Width" : "Mobile (360px)";
            },
            get hasInlineCidEmbedded() {
                return Boolean(this.result && Number(this.result.inline_images_count || 0) > 0);
            },
            get inlineCidBadgeLabel() {
                const cnt = Number((this.result && this.result.inline_images_count) || 0);
                return `Inline CID: ${cnt} ${cnt === 1 ? "image" : "images"}`;
            },
            get skippedCidItems() {
                if (!this.result || !Array.isArray(this.result.skipped_cid_images)) return [];
                return this.result.skipped_cid_images;
            },
            get hasSkippedCidImages() {
                return this.skippedCidItems.length > 0;
            },
            skippedCidReasonText(item) {
                if (!item) return "";
                const kb = item.size_bytes ? ` (${Math.max(1, Math.round(Number(item.size_bytes) / 1024))} KB)` : "";
                if (item.reason === "exceeds_per_image_limit") {
                    return `${item.filename}${kb}: exceeds 512 KB per-image CID limit (kept as hosted URL)`;
                }
                if (item.reason === "exceeds_total_limit") {
                    return `${item.filename}${kb}: exceeds 1 MB total CID limit (kept as hosted URL)`;
                }
                if (item.reason === "missing") {
                    return `${item.filename}: file missing on disk`;
                }
                return `${item.filename}${kb}: skipped (${item.reason || "error"})`;
            },
            syncIframe() {
                const iframe = document.getElementById("live-preview-iframe");
                if (iframe) {
                    iframe.srcdoc = this.iframeSrcdoc;
                    iframe.style.width = this.mobileWidth ? "360px" : "100%";
                }
            },
            close() {
                this.show = false;
            },
            setHtmlMode() {
                this.viewMode = "html";
            },
            setTextMode() {
                this.viewMode = "text";
            },
            toggleDarkBg() {
                this.darkBg = !this.darkBg;
                this.syncIframe();
            },
            toggleMobileWidth() {
                this.mobileWidth = !this.mobileWidth;
                this.syncIframe();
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
                        setTimeout(() => this.syncIframe(), 0);
                    } else {
                        notify(await readErrorDetail(res, "Failed to render preview."), "error");
                        this.show = false;
                    }
                } finally {
                    this.loading = false;
                }
            },
        };
    }

    function imagePickerModal() {
        return {
            show: false,
            target: "personal",
            context: "personal",
            domainName: "",
            canUploadPersonal: Boolean(bootstrap.canUploadPersonalAssets),
            uploading: false,
            assets: [],
            externalUrl: "",
            close() {
                this.show = false;
            },
            onAssetsUpdated() {
                if (this.show) this.fetchPickerAssets();
            },
            triggerPersonalUpload() {
                if (this.$refs.pickerFileInput) this.$refs.pickerFileInput.click();
            },
            assetScopeBadge(asset) {
                if (asset.scope === "personal") return "Personal";
                if (asset.scope === "domain") return asset.can_edit ? "Domain" : "Domain (RO)";
                return asset.can_edit ? "Global" : "Global (RO)";
            },
            openAssetEditor(asset) {
                this.$dispatch("open-image-editor", asset);
            },
            insertAsset(asset) {
                this.insertUrl(asset.public_url, asset.original_name);
            },
            insertExternal() {
                this.insertUrl(this.externalUrl, "Image");
            },
            async open(detail) {
                if (typeof detail === "string") {
                    this.target = detail;
                    this.context = detail === "personal" ? "personal" : "admin";
                    this.domainName = "";
                    this.canUploadPersonal = Boolean(bootstrap.canUploadPersonalAssets);
                } else {
                    const d = detail || {};
                    this.target = d.target || "personal";
                    this.context = d.context || (this.target === "personal" ? "personal" : "admin");
                    this.domainName = d.domainName || "";
                    this.canUploadPersonal =
                        typeof d.canUploadPersonal === "boolean"
                            ? d.canUploadPersonal
                            : Boolean(bootstrap.canUploadPersonalAssets);
                }
                this.externalUrl = "";
                this.show = true;
                await this.fetchPickerAssets();
            },
            async fetchPickerAssets() {
                const params = new URLSearchParams({ context: this.context });
                if (this.domainName) params.set("domain_name", this.domainName);
                const res = await apiFetch(`/api/assets?${params.toString()}`);
                if (res.ok) {
                    this.assets = await res.json();
                }
            },
            async uploadPersonalInPicker(event) {
                const file = event.target.files[0];
                if (!file) return;
                this.uploading = true;
                try {
                    const form = new FormData();
                    form.append("file", file);
                    const res = await apiFetch("/api/assets/personal", { method: "POST", body: form });
                    if (res.ok) {
                        notify("Image uploaded!");
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                        await this.fetchPickerAssets();
                    } else {
                        notify(await readErrorDetail(res, "Upload failed."), "error");
                    }
                } finally {
                    this.uploading = false;
                    event.target.value = "";
                }
            },
            insertUrl(url, altText = "Logo") {
                if (insertImageUrlIntoTarget(this.target, url, altText)) {
                    this.show = false;
                }
            },
        };
    };

    function dryRunPanel() {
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
            get resolvedVariableEntries() {
                if (!this.result || !this.result.resolved_variables) return [];
                return Object.entries(this.result.resolved_variables).map(([key, val]) => ({
                    key,
                    value: val || "(empty)",
                }));
            },
            get statusBadgeLabel() {
                return this.result && this.result.would_inject ? "Would Inject" : "Skipped";
            },
            get sourceBadgeLabel() {
                return `Source: ${(this.result && this.result.effective_source) || ""}`;
            },
            get profileBadgeLabel() {
                return `Profile: ${(this.result && this.result.profile_source) || "authentik"}`;
            },
            get authentikBadgeLabel() {
                return `Authentik: ${(this.result && this.result.authentik_status) || ""}`;
            },
            get footerNoteLabel() {
                return this.result && this.result.footer_only
                    ? "Note: Domain-wide footer shown standalone (no main signature set)."
                    : "Note: Footer below is a domain-wide setting.";
            },
            get darkBgLabel() {
                return this.darkBg ? "Light Bg" : "Dark Bg";
            },
            get widthToggleLabel() {
                return this.mobileWidth ? "Desktop Width" : "Mobile (360px)";
            },
            get hasInlineCidEmbedded() {
                return Boolean(this.result && Number(this.result.inline_images_count || 0) > 0);
            },
            get inlineCidBadgeLabel() {
                const cnt = Number((this.result && this.result.inline_images_count) || 0);
                return `Inline CID: ${cnt} ${cnt === 1 ? "image" : "images"}`;
            },
            get skippedCidItems() {
                if (!this.result || !Array.isArray(this.result.skipped_cid_images)) return [];
                return this.result.skipped_cid_images;
            },
            get hasSkippedCidImages() {
                return this.skippedCidItems.length > 0;
            },
            skippedCidReasonText(item) {
                if (!item) return "";
                const kb = item.size_bytes ? ` (${Math.max(1, Math.round(Number(item.size_bytes) / 1024))} KB)` : "";
                if (item.reason === "exceeds_per_image_limit") {
                    return `${item.filename}${kb}: exceeds 512 KB per-image CID limit (kept as hosted URL)`;
                }
                if (item.reason === "exceeds_total_limit") {
                    return `${item.filename}${kb}: exceeds 1 MB total CID limit (kept as hosted URL)`;
                }
                if (item.reason === "missing") {
                    return `${item.filename}: file missing on disk`;
                }
                return `${item.filename}${kb}: skipped (${item.reason || "error"})`;
            },
            syncIframe() {
                const iframe = document.getElementById("dry-run-preview-iframe");
                if (iframe) {
                    iframe.srcdoc = this.previewSrcdoc;
                    iframe.style.width = this.mobileWidth ? "360px" : "100%";
                }
            },
            setHtmlMode() {
                this.viewMode = "html";
            },
            setTextMode() {
                this.viewMode = "text";
            },
            toggleDarkBg() {
                this.darkBg = !this.darkBg;
                this.syncIframe();
            },
            toggleMobileWidth() {
                this.mobileWidth = !this.mobileWidth;
                this.syncIframe();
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
                        setTimeout(() => this.syncIframe(), 0);
                    } else {
                        notify(await readErrorDetail(res, "Dry-run lookup failed."), "error");
                    }
                } finally {
                    this.loading = false;
                }
            },
        };
    }

    function assetsPanel() {
        return {
            isGlobalAdmin: Boolean(bootstrap.isGlobalAdmin),
            domains: [],
            assets: [],
            filterKey: "all",
            uploadScope: bootstrap.isGlobalAdmin ? "global" : "domain",
            uploadDomainId: "",
            uploadAllDomains: true,
            uploadAssignedDomainIds: [],
            uploadVisibleToUsers: true,
            uploadDomainAdminCanEdit: false,
            domainQuotaInfo: null,
            quotaLimits: { max_file_bytes: 1048576, max_domain_total_bytes: 52428800 },
            uploading: false,
            showOrphansModal: false,
            loadingOrphans: false,
            orphans: [],
            selectedOrphanIds: [],
            orphanReclaimableBytes: 0,
            cleaningOrphans: false,

            async initAndFetch() {
                const domRes = await apiFetch("/domains/");
                if (domRes.ok) {
                    this.domains = await domRes.json();
                    if (!this.uploadDomainId && this.domains.length > 0) {
                        this.uploadDomainId = String(this.domains[0].id);
                    }
                }
                await this.fetchAssets();
            },

            async onFilterChange() {
                if (this.filterKey.startsWith("domain:")) {
                    const did = this.filterKey.split(":")[1];
                    this.uploadDomainId = did;
                }
                await this.refreshDomainQuota();
                await this.fetchAssets();
            },

            async refreshDomainQuota() {
                if (this.isGlobalAdmin || !this.uploadDomainId) {
                    this.domainQuotaInfo = null;
                    return;
                }
                const qRes = await apiFetch(`/api/assets/quota-status?domain_id=${encodeURIComponent(this.uploadDomainId)}`);
                if (qRes.ok) {
                    const q = await qRes.json();
                    this.quotaLimits = q.limits || this.quotaLimits;
                    this.domainQuotaInfo = q.domain;
                }
            },

            async fetchAssets() {
                const params = new URLSearchParams();
                if (this.filterKey === "global" || this.filterKey === "personal") {
                    params.set("scope", this.filterKey);
                } else if (this.filterKey.startsWith("domain:")) {
                    params.set("domain_id", this.filterKey.split(":")[1]);
                } else {
                    params.set("scope", "all");
                }
                const res = await apiFetch(`/api/admin/assets?${params.toString()}`);
                if (res.ok) {
                    this.assets = await res.json();
                } else {
                    notify(await readErrorDetail(res, "Failed to load assets."), "error");
                }
                if (!this.isGlobalAdmin && this.uploadDomainId) {
                    const qRes = await apiFetch(`/api/assets/quota-status?domain_id=${encodeURIComponent(this.uploadDomainId)}`);
                    if (qRes.ok) {
                        const q = await qRes.json();
                        this.quotaLimits = q.limits || this.quotaLimits;
                        this.domainQuotaInfo = q.domain;
                    }
                }
            },

            async upload(event) {
                const file = event.target.files[0];
                if (!file) return;
                if (this.uploadScope === "domain" && !this.uploadDomainId) {
                    notify("Please select a target domain first.", "error");
                    event.target.value = "";
                    return;
                }
                this.uploading = true;
                try {
                    const form = new FormData();
                    form.append("file", file);
                    form.append("scope", this.uploadScope);
                    if (this.uploadScope === "domain") {
                        form.append("domain_id", this.uploadDomainId);
                    } else {
                        form.append("all_domains", this.uploadAllDomains ? "true" : "false");
                        form.append("assigned_domain_ids", JSON.stringify(this.uploadAssignedDomainIds.map(Number)));
                        form.append("domain_admin_can_edit", this.uploadDomainAdminCanEdit ? "true" : "false");
                    }
                    form.append("visible_to_users", this.uploadVisibleToUsers ? "true" : "false");

                    const res = await apiFetch("/api/admin/assets", { method: "POST", body: form });
                    if (res.ok) {
                        notify("Image uploaded!");
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                        await this.fetchAssets();
                    } else {
                        notify(await readErrorDetail(res, "Image upload failed."), "error");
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

            formatBytes(bytes) {
                const val = Number(bytes || 0);
                if (val < 1024) return `${val} B`;
                if (val < 1024 * 1024) return `${(val / 1024).toFixed(1)} KB`;
                return `${(val / (1024 * 1024)).toFixed(2)} MB`;
            },

            domainOptionValue(d) {
                return `domain:${d.id}`;
            },
            domainOptionLabel(d) {
                return `Domain: ${d.domain_name}`;
            },
            domainIdStr(d) {
                return String(d.id);
            },
            triggerUploadPicker() {
                if (this.$refs.assetFileInput) this.$refs.assetFileInput.click();
            },
            get domainQuotaUsedLabel() {
                if (!this.domainQuotaInfo) return "";
                return `${this.formatBytes(this.domainQuotaInfo.used_bytes)} / ${this.formatBytes(this.quotaLimits.max_domain_total_bytes)}`;
            },
            get domainQuotaMaxFileLabel() {
                return `Max file size: ${this.formatBytes(this.quotaLimits.max_file_bytes)} (Global Admin assets exempt)`;
            },
            get orphanSummaryText() {
                return `${this.orphans.length} unreferenced asset(s) (${this.formatBytes(this.orphanReclaimableBytes)} reclaimable)`;
            },
            get deleteOrphansButtonLabel() {
                return this.cleaningOrphans ? "Cleaning..." : `Delete Selected (${this.selectedOrphanIds.length})`;
            },
            orphanSubtitle(orp) {
                const dom = orp.domain_name ? ` · ${orp.domain_name}` : "";
                const owner = orp.owner_email ? ` · ${orp.owner_email}` : "";
                return `${orp.scope || "personal"}${dom}${owner}`;
            },
            orphanTotalBytes(orp) {
                return this.formatBytes((orp.size_bytes || 0) + (orp.original_size_bytes || 0));
            },
            assetSpecsText(asset) {
                const dims = asset.width && asset.height ? `${asset.width}×${asset.height} px • ` : "";
                return `${dims}${Math.round(asset.size_bytes / 1024)} KB • ${asset.content_type}`;
            },
            assetScopeText(asset) {
                if (asset.scope === "global") {
                    return asset.all_domains ? "Global (All Domains)" : `Global (${asset.assigned_domains.length} domains)`;
                }
                if (asset.scope === "domain") {
                    return `Domain: ${asset.domain_name || "Unknown"}`;
                }
                return `Personal: ${asset.owner_email}`;
            },
            copyAssetUrl(asset) {
                this.copyText(asset.public_url, "Copied image URL!");
            },
            copyAssetImgTag(asset) {
                const safeAlt = String(asset.original_name || "").replace(/"/g, "");
                this.copyText(`<img src="${asset.public_url}" alt="${safeAlt}">`, "Copied <img> tag!");
            },
            openAssetEditor(asset) {
                this.$dispatch("open-image-editor", asset);
            },
            openAssetMeta(asset) {
                this.$dispatch("open-asset-meta", { asset, domains: this.domains });
            },
            confirmDeleteAsset(asset) {
                this.$dispatch("open-confirm", { action: "delete-asset", targetId: asset.id, label: asset.original_name });
            },
            selectAllOrphans() {
                this.toggleAllOrphans(true);
            },
            clearSelectedOrphans() {
                this.toggleAllOrphans(false);
            },
            closeOrphansModal() {
                this.showOrphansModal = false;
            },

            async openOrphansModal() {
                this.showOrphansModal = true;
                this.loadingOrphans = true;
                this.selectedOrphanIds = [];
                try {
                    const res = await apiFetch("/api/admin/assets/orphans");
                    if (res.ok) {
                        const data = await res.json();
                        this.orphans = data.orphans || [];
                        this.orphanReclaimableBytes = Number(data.total_reclaimable_bytes || 0);
                    } else {
                        notify(await readErrorDetail(res, "Failed to scan orphaned assets."), "error");
                    }
                } finally {
                    this.loadingOrphans = false;
                }
            },

            toggleAllOrphans(checked) {
                this.selectedOrphanIds = checked ? this.orphans.map((o) => String(o.id)) : [];
            },

            async cleanupSelectedOrphans() {
                const ids = this.selectedOrphanIds.map(Number).filter((n) => n > 0);
                if (ids.length === 0) return;
                this.cleaningOrphans = true;
                try {
                    const res = await apiFetch("/api/admin/assets/orphans/cleanup", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ asset_ids: ids }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        notify(`Deleted ${data.deleted_count} orphan asset(s), reclaimed ${this.formatBytes(data.reclaimed_bytes)}.`);
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                        await this.fetchAssets();
                        await this.openOrphansModal();
                    } else {
                        notify(await readErrorDetail(res, "Failed to delete orphan assets."), "error");
                    }
                } finally {
                    this.cleaningOrphans = false;
                }
            },
        };
    };

    function assetMetaModal() {
        return {
            show: false,
            saving: false,
            isGlobalAdmin: Boolean(bootstrap.isGlobalAdmin),
            assetId: null,
            scope: "global",
            originalName: "",
            visibleToUsers: true,
            domainAdminCanEdit: false,
            allDomains: true,
            assignedDomainIds: [],
            domains: [],
            close() {
                this.show = false;
            },
            open(detail) {
                const a = detail.asset;
                this.assetId = a.id;
                this.scope = a.scope;
                this.originalName = a.original_name;
                this.visibleToUsers = Boolean(a.visible_to_users);
                this.domainAdminCanEdit = Boolean(a.domain_admin_can_edit);
                this.allDomains = Boolean(a.all_domains);
                this.assignedDomainIds = [...(a.assigned_domain_ids || [])];
                this.domains = detail.domains || [];
                this.show = true;
            },
            async save() {
                this.saving = true;
                try {
                    const body = {
                        original_name: this.originalName,
                        visible_to_users: this.visibleToUsers,
                    };
                    if (this.isGlobalAdmin && this.scope === "global") {
                        body.domain_admin_can_edit = this.domainAdminCanEdit;
                        body.all_domains = this.allDomains;
                        body.assigned_domain_ids = this.allDomains ? [] : this.assignedDomainIds.map(Number);
                    }
                    const res = await apiFetch(`/api/assets/${this.assetId}/metadata`, {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(body),
                    });
                    if (res.ok) {
                        notify("Asset settings updated!");
                        this.show = false;
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                    } else {
                        notify(await readErrorDetail(res, "Failed to update asset settings."), "error");
                    }
                } finally {
                    this.saving = false;
                }
            },
        };
    };

    function imageEditorModal() {
        return {
            show: false,
            loading: false,
            saving: false,
            asset: null,
            imgObj: null,
            objectUrl: "",
            transformedDataUrl: "",
            transW: 1,
            transH: 1,
            rotate: 0,
            flipH: false,
            flipV: false,
            cropEnabled: false,
            aspectPreset: null,
            normX: 0.1,
            normY: 0.1,
            normW: 0.8,
            normH: 0.8,
            dragMode: null,
            dragStartX: 0,
            dragStartY: 0,
            dragOrigRect: null,
            resizeW: "",
            resizeH: "",
            lockAspect: true,
            canvasBgMode: "checker-dark",

            get headerSubtitle() {
                if (!this.asset) return "";
                return `${this.asset.original_name} • Original: ${this.asset.orig_width}×${this.asset.orig_height} px`;
            },
            get cropBoxStyle() {
                return `left: ${(this.normX * 100).toFixed(3)}%; top: ${(this.normY * 100).toFixed(3)}%; width: ${(this.normW * 100).toFixed(3)}%; height: ${(this.normH * 100).toFixed(3)}%;`;
            },
            get cropReadout() {
                const px = this.computePixelCrop();
                return `Crop: ${px.w}×${px.h} px (x=${px.x}, y=${px.y}) inside ${this.transW}×${this.transH}`;
            },
            rotateLeft() { this.rotateStep(-90); },
            rotateRight() { this.rotateStep(90); },
            flipHorizontal() { this.toggleFlip("h"); },
            flipVertical() { this.toggleFlip("v"); },
            setAspectFree() { this.setAspectPreset(null); },
            setAspect1to1() { this.setAspectPreset(1); },
            setAspect16to9() { this.setAspectPreset(16 / 9); },
            setAspect4to3() { this.setAspectPreset(4 / 3); },
            setAspect3to1() { this.setAspectPreset(3); },
            get isAspect16to9() { return this.aspectPreset !== null && Math.abs(this.aspectPreset - (16 / 9)) < 0.01; },
            get isAspect4to3() { return this.aspectPreset !== null && Math.abs(this.aspectPreset - (4 / 3)) < 0.01; },
            onResizeWInput() { this.onResizeInput("w"); },
            onResizeHInput() { this.onResizeInput("h"); },
            applyWidth120() { this.applyWidthPreset(120); },
            applyWidth180() { this.applyWidthPreset(180); },
            applyWidth240() { this.applyWidthPreset(240); },
            applyWidth320() { this.applyWidthPreset(320); },
            setBgCheckerDark() { this.canvasBgMode = "checker-dark"; },
            setBgCheckerLight() { this.canvasBgMode = "checker-light"; },
            setBgSolid() { this.canvasBgMode = "solid"; },
            startDragMove(e) { this.startDrag("move", e); },
            startDragNW(e) { this.startDrag("nw", e); },
            startDragNE(e) { this.startDrag("ne", e); },
            startDragSW(e) { this.startDrag("sw", e); },
            startDragSE(e) { this.startDrag("se", e); },

            async open(asset) {
                this.close();
                this.asset = asset;
                this.show = true;
                this.loading = true;
                const params = asset.edit_params || {};
                this.rotate = [0, 90, 180, 270].includes(Number(params.rotate)) ? Number(params.rotate) : 0;
                this.flipH = Boolean(params.flip_h);
                this.flipV = Boolean(params.flip_v);
                this.resizeW = params.resize_w ? String(params.resize_w) : "";
                this.resizeH = params.resize_h ? String(params.resize_h) : "";
                this.aspectPreset = null;

                try {
                    const res = await apiFetch(`/api/assets/${asset.id}/original`);
                    if (!res.ok) {
                        notify(await readErrorDetail(res, "Failed to load original image."), "error");
                        this.close();
                        return;
                    }
                    const blob = await res.blob();
                    this.objectUrl = URL.createObjectURL(blob);
                    const img = new Image();
                    await new Promise((resolve, reject) => {
                        img.onload = resolve;
                        img.onerror = reject;
                        img.src = this.objectUrl;
                    });
                    this.imgObj = img;
                    this.renderTransformedCanvas();

                    if (params.crop && this.transW > 0 && this.transH > 0) {
                        this.cropEnabled = true;
                        this.normX = Math.max(0, Math.min(0.95, params.crop.x / this.transW));
                        this.normY = Math.max(0, Math.min(0.95, params.crop.y / this.transH));
                        this.normW = Math.max(0.05, Math.min(1 - this.normX, params.crop.w / this.transW));
                        this.normH = Math.max(0.05, Math.min(1 - this.normY, params.crop.h / this.transH));
                    } else {
                        this.cropEnabled = false;
                        this.normX = 0.08;
                        this.normY = 0.08;
                        this.normW = 0.84;
                        this.normH = 0.84;
                    }
                } catch (_err) {
                    notify("Unable to load original image for editing.", "error");
                    this.close();
                } finally {
                    this.loading = false;
                }
            },

            close() {
                this.show = false;
                this.dragMode = null;
                if (this.objectUrl) {
                    URL.revokeObjectURL(this.objectUrl);
                    this.objectUrl = "";
                }
                this.imgObj = null;
                this.transformedDataUrl = "";
            },

            renderTransformedCanvas() {
                if (!this.imgObj) return;
                const iw = this.imgObj.naturalWidth || this.imgObj.width;
                const ih = this.imgObj.naturalHeight || this.imgObj.height;
                const swapped = this.rotate === 90 || this.rotate === 270;
                const cw = swapped ? ih : iw;
                const ch = swapped ? iw : ih;
                this.transW = cw;
                this.transH = ch;

                const canvas = document.createElement("canvas");
                canvas.width = cw;
                canvas.height = ch;
                const ctx = canvas.getContext("2d");
                ctx.translate(cw / 2, ch / 2);
                ctx.scale(this.flipH ? -1 : 1, this.flipV ? -1 : 1);
                ctx.rotate((this.rotate * Math.PI) / 180);
                ctx.drawImage(this.imgObj, -iw / 2, -ih / 2);
                this.transformedDataUrl = canvas.toDataURL("image/png");
            },

            rotateStep(delta) {
                this.rotate = (this.rotate + delta + 360) % 360;
                this.renderTransformedCanvas();
                if (this.cropEnabled && this.aspectPreset) {
                    this.setAspectPreset(this.aspectPreset);
                }
            },

            toggleFlip(axis) {
                if (axis === "h") this.flipH = !this.flipH;
                else this.flipV = !this.flipV;
                this.renderTransformedCanvas();
            },

            setAspectPreset(ratio) {
                this.aspectPreset = ratio;
                if (!ratio || this.transW <= 0 || this.transH <= 0) return;
                // Compute normalized box matching pixel ratio inside current image bounds.
                const cx = this.normX + this.normW / 2;
                const cy = this.normY + this.normH / 2;
                let pixW = Math.min(this.transW * 0.85, this.transH * 0.85 * ratio);
                let pixH = pixW / ratio;
                if (pixH > this.transH * 0.9) {
                    pixH = this.transH * 0.9;
                    pixW = pixH * ratio;
                }
                const nw = Math.max(0.05, Math.min(1, pixW / this.transW));
                const nh = Math.max(0.05, Math.min(1, pixH / this.transH));
                this.normW = nw;
                this.normH = nh;
                this.normX = Math.max(0, Math.min(1 - nw, cx - nw / 2));
                this.normY = Math.max(0, Math.min(1 - nh, cy - nh / 2));
            },

            startDrag(mode, event) {
                if (!this.cropEnabled) return;
                this.dragMode = mode;
                this.dragStartX = event.clientX;
                this.dragStartY = event.clientY;
                this.dragOrigRect = { x: this.normX, y: this.normY, w: this.normW, h: this.normH };
            },

            onPointerMove(event) {
                if (!this.dragMode || !this.dragOrigRect || !this.$refs.stageImg) return;
                const rect = this.$refs.stageImg.getBoundingClientRect();
                if (!rect.width || !rect.height) return;
                const dx = (event.clientX - this.dragStartX) / rect.width;
                const dy = (event.clientY - this.dragStartY) / rect.height;
                const o = this.dragOrigRect;
                const minNormW = Math.min(0.95, 8 / Math.max(this.transW, 1));
                const minNormH = Math.min(0.95, 8 / Math.max(this.transH, 1));

                if (this.dragMode === "move") {
                    this.normX = Math.max(0, Math.min(1 - o.w, o.x + dx));
                    this.normY = Math.max(0, Math.min(1 - o.h, o.y + dy));
                    return;
                }

                let nx = o.x;
                let ny = o.y;
                let nw = o.w;
                let nh = o.h;
                if (this.dragMode.includes("e")) {
                    nw = Math.max(minNormW, Math.min(1 - o.x, o.w + dx));
                }
                if (this.dragMode.includes("s")) {
                    nh = Math.max(minNormH, Math.min(1 - o.y, o.h + dy));
                }
                if (this.dragMode.includes("w")) {
                    const right = o.x + o.w;
                    nx = Math.max(0, Math.min(right - minNormW, o.x + dx));
                    nw = right - nx;
                }
                if (this.dragMode.includes("n")) {
                    const bottom = o.y + o.h;
                    ny = Math.max(0, Math.min(bottom - minNormH, o.y + dy));
                    nh = bottom - ny;
                }

                if (this.aspectPreset) {
                    const targetNormRatio = (this.aspectPreset * this.transH) / Math.max(this.transW, 1);
                    nh = Math.max(minNormH, nw / targetNormRatio);
                    if (ny + nh > 1) {
                        nh = 1 - ny;
                        nw = nh * targetNormRatio;
                    }
                    if (nx + nw > 1) {
                        nw = 1 - nx;
                        nh = nw / targetNormRatio;
                    }
                }

                this.normX = nx;
                this.normY = ny;
                this.normW = nw;
                this.normH = nh;
            },

            onPointerUp() {
                this.dragMode = null;
                this.dragOrigRect = null;
            },

            computePixelCrop() {
                const x = Math.max(0, Math.round(this.normX * this.transW));
                const y = Math.max(0, Math.round(this.normY * this.transH));
                const w = Math.max(8, Math.min(this.transW - x, Math.round(this.normW * this.transW)));
                const h = Math.max(8, Math.min(this.transH - y, Math.round(this.normH * this.transH)));
                return { x, y, w, h };
            },

            onResizeInput(changed) {
                if (!this.lockAspect) return;
                const base = this.cropEnabled ? this.computePixelCrop() : { w: this.transW, h: this.transH };
                const ratio = base.w / Math.max(base.h, 1);
                if (changed === "w" && this.resizeW) {
                    const wVal = Number(this.resizeW);
                    if (wVal > 0) this.resizeH = String(Math.max(16, Math.round(wVal / ratio)));
                } else if (changed === "h" && this.resizeH) {
                    const hVal = Number(this.resizeH);
                    if (hVal > 0) this.resizeW = String(Math.max(16, Math.round(hVal * ratio)));
                }
            },

            applyWidthPreset(px) {
                this.resizeW = String(px);
                if (this.lockAspect) {
                    this.onResizeInput("w");
                } else {
                    this.resizeH = "";
                }
            },

            resetTransforms() {
                this.rotate = 0;
                this.flipH = false;
                this.flipV = false;
                this.cropEnabled = false;
                this.aspectPreset = null;
                this.resizeW = "";
                this.resizeH = "";
                this.normX = 0.08;
                this.normY = 0.08;
                this.normW = 0.84;
                this.normH = 0.84;
                this.renderTransformedCanvas();
            },

            async saveEdits() {
                if (!this.asset) return;
                this.saving = true;
                try {
                    const body = {
                        rotate: this.rotate,
                        flip_h: this.flipH,
                        flip_v: this.flipV,
                        crop: this.cropEnabled ? this.computePixelCrop() : null,
                        resize_w: this.resizeW ? Number(this.resizeW) : null,
                        resize_h: this.resizeH ? Number(this.resizeH) : null,
                    };
                    const res = await apiFetch(`/api/assets/${this.asset.id}/edit`, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(body),
                    });
                    if (res.ok) {
                        notify("Image edits applied cleanly!");
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                        this.close();
                    } else {
                        notify(await readErrorDetail(res, "Failed to apply image edits."), "error");
                    }
                } finally {
                    this.saving = false;
                }
            },

            async revertToOriginal() {
                if (!this.asset) return;
                this.saving = true;
                try {
                    const res = await apiFetch(`/api/assets/${this.asset.id}/revert`, { method: "POST" });
                    if (res.ok) {
                        notify("Image reverted to original!");
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                        this.close();
                    } else {
                        notify(await readErrorDetail(res, "Failed to revert image."), "error");
                    }
                } finally {
                    this.saving = false;
                }
            },
        };
    };

    function auditPanel() {
        return {
            logs: [],
            filterQ: "",
            filterAction: "",
            filterActor: "",
            filterDomain: "",
            filterLimit: "100",
            get csvExportUrl() {
                return this.exportUrl("csv");
            },
            get jsonExportUrl() {
                return this.exportUrl("json");
            },
            formatDetails(details) {
                return JSON.stringify(details);
            },

            buildAuditParams() {
                const p = new URLSearchParams();
                p.set("limit", String(this.filterLimit || 100));
                if (this.filterQ.trim()) p.set("q", this.filterQ.trim());
                if (this.filterAction.trim()) p.set("action", this.filterAction.trim());
                if (this.filterActor.trim()) p.set("actor", this.filterActor.trim());
                if (this.filterDomain.trim()) p.set("domain_name", this.filterDomain.trim());
                return p.toString();
            },

            async fetchLogs() {
                const qs = this.buildAuditParams();
                const res = await apiFetch(`/api/admin/audit-logs?${qs}`);
                if (res.ok) {
                    this.logs = await res.json();
                } else {
                    notify(await readErrorDetail(res, "Failed to load audit log."), "error");
                }
            },

            clearFilters() {
                this.filterQ = "";
                this.filterAction = "";
                this.filterActor = "";
                this.filterDomain = "";
                this.filterLimit = "100";
                this.fetchLogs();
            },

            exportUrl(format) {
                const p = new URLSearchParams(this.buildAuditParams());
                p.set("format", format);
                return `/api/admin/audit-logs/export?${p.toString()}`;
            },
        };
    };

    function accessControlPanel() {
        return {
            users: [],
            availableDomains: [],
            modalOpen: false,
            editingId: null,
            formEmail: "",
            formDomainIds: [],
            formSignatureEmails: [],
            newSigInput: "",
            formNotes: "",
            saving: false,
            checkingEmail: false,
            emailCheck: null,

            closeModal() {
                this.modalOpen = false;
            },
            openNewModal() {
                this.openModal(null);
            },
            onEmailBlur() {
                this.checkEmail(this.formEmail);
            },
            checkCurrentEmail() {
                this.checkEmail(this.formEmail);
            },
            confirmDeleteUser(entry) {
                this.$dispatch("open-confirm", { action: "delete-access-user", targetId: entry.id, label: entry.email });
            },
            entryStatusWarningText(entry) {
                return (entry.authentik_status && entry.authentik_status.warning) || "Not in Authentik group";
            },
            entryEditTitle(entry) {
                return entry.authentik_status && entry.authentik_status.disabled_by_admin_group
                    ? "Global Admin group members cannot have delegated entries edited"
                    : "Edit access";
            },

            async loadAll() {
                const [usersRes, domRes] = await Promise.all([
                    apiFetch("/api/admin/access-control"),
                    apiFetch("/domains/"),
                ]);
                if (usersRes.ok) this.users = await usersRes.json();
                if (domRes.ok) this.availableDomains = await domRes.json();
            },

            openModal(entry) {
                if (entry) {
                    this.editingId = entry.id;
                    this.formEmail = entry.email;
                    this.formDomainIds = [...(entry.domain_ids || [])];
                    this.formSignatureEmails = [...(entry.signature_emails || [])];
                    this.formNotes = entry.notes || "";
                } else {
                    this.editingId = null;
                    this.formEmail = "";
                    this.formDomainIds = [];
                    this.formSignatureEmails = [];
                    this.formNotes = "";
                }
                this.newSigInput = "";
                this.emailCheck = null;
                this.checkingEmail = false;
                this.modalOpen = true;
            },

            async checkEmail(rawEmail) {
                const email = (rawEmail || "").trim().toLowerCase();
                if (!email || !email.includes("@")) {
                    this.emailCheck = null;
                    return;
                }
                this.checkingEmail = true;
                try {
                    const res = await apiFetch(`/api/admin/access-control/check-email?email=${encodeURIComponent(email)}`);
                    if (res.ok) {
                        this.emailCheck = await res.json();
                    } else {
                        this.emailCheck = null;
                    }
                } finally {
                    this.checkingEmail = false;
                }
            },

            addSignatureEmails() {
                const raw = (this.newSigInput || "").trim();
                if (!raw) return;
                const parts = raw.split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
                for (const em of parts) {
                    if (!em.includes("@")) {
                        notify(`Invalid email: ${em}`, "error");
                        continue;
                    }
                    if (!this.formSignatureEmails.includes(em)) {
                        this.formSignatureEmails.push(em);
                    }
                }
                this.newSigInput = "";
            },

            removeSignatureEmail(idx) {
                this.formSignatureEmails.splice(idx, 1);
            },

            async save() {
                this.addSignatureEmails();
                this.saving = true;
                try {
                    const body = {
                        email: this.formEmail,
                        domain_ids: this.formDomainIds.map(Number),
                        signature_emails: this.formSignatureEmails,
                        notes: this.formNotes,
                    };
                    const url = this.editingId ? `/api/admin/access-control/${this.editingId}` : "/api/admin/access-control";
                    const method = this.editingId ? "PUT" : "POST";
                    const res = await apiFetch(url, {
                        method,
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(body),
                    });
                    if (res.ok) {
                        notify("Delegated permissions saved!");
                        this.modalOpen = false;
                        await this.loadAll();
                    } else {
                        notify(await readErrorDetail(res, "Failed to save delegated user."), "error");
                    }
                } finally {
                    this.saving = false;
                }
            },
        };
    };

    function brandingSettingsPanel() {
        return {
            brandingState: { has_logo: false, has_favicon: false, app_name: "OpenSigWeave", app_color: "#60a5fa", writable: true, branding_dir: "" },
            appNameInput: "OpenSigWeave",
            appColorInput: "#60a5fa",
            sysSettings: {
                domain_admin_audit_log_enabled: true,
                plus_address_handling_enabled: false,
                plus_address_fallback_override: true,
                plus_address_preserve_tag_in_email_var: false,
                authentik_token_source: "none",
                authentik_webhook_source: "none",
                authentik_webhook_configured: false,
                reverse_proxy: {
                    deploy_mode: bootstrap.deployMode || "bare_metal",
                    app_base_url: "",
                    app_base_url_valid: false,
                    session_https_only: true,
                    forwarded_allow_ips: "127.0.0.1",
                    forwarded_allow_ips_source: "default",
                    forwarded_allow_ips_configured: false,
                    request_scheme: "http",
                    request_host: "",
                    client_ip: "",
                    saw_x_forwarded_proto: false,
                    saw_x_forwarded_for: false,
                    proxy_headers_trusted: true,
                    oidc_redirect_uri: "",
                    oidc_post_logout_uri: "",
                    warnings: [],
                },
            },
            quotaForm: { maxFileMb: 1, maxUserCount: 0, maxUserTotalMb: 10, maxDomainTotalMb: 50, auditLogRetentionDays: 0 },
            savingText: false,
            savingSys: false,
            authentikTokenInput: "",
            savingToken: false,
            authentikWebhookSecretInput: "",
            savingWebhookSecret: false,
            testingAuthentik: false,
            authentikTestResult: null,

            get logoPreviewUrl() {
                return this.brandingState.has_logo ? `/branding/logo.png?v=${this.brandingState.logo_version || 0}` : "";
            },
            get faviconPreviewUrl() {
                return this.brandingState.has_favicon ? `/branding/favicon.ico?v=${this.brandingState.favicon_version || 0}` : "";
            },
            get authentikTokenBadgeText() {
                if (this.sysSettings.authentik_token_source === "env") return "Configured via .env (read-only)";
                if (this.sysSettings.authentik_token_source === "ui") return "Configured via UI (encrypted)";
                return "Not Configured";
            },
            get authentikWebhookBadgeText() {
                if (this.sysSettings.authentik_webhook_source === "env") return "Configured via .env (read-only)";
                if (this.sysSettings.authentik_webhook_source === "ui") return "Configured via UI (encrypted)";
                return "Not Configured";
            },
            get reverseProxy() {
                return this.sysSettings.reverse_proxy || {};
            },
            get reverseProxyWarnings() {
                return Array.isArray(this.reverseProxy.warnings) ? this.reverseProxy.warnings : [];
            },
            get reverseProxyHasWarnings() {
                return this.reverseProxyWarnings.length > 0;
            },
            get reverseProxyBadgeText() {
                return this.reverseProxyHasWarnings ? "Attention Needed" : "Healthy";
            },
            get reverseProxyForwardedIpsText() {
                const rp = this.reverseProxy;
                const val = rp.forwarded_allow_ips || "127.0.0.1";
                if (rp.forwarded_allow_ips_source === "cli") return `${val} (CLI flag)`;
                if (rp.forwarded_allow_ips_source === "env" || rp.forwarded_allow_ips_configured) return `${val} (env)`;
                return `${val} (default)`;
            },
            get reverseProxySessionHttpsText() {
                return this.reverseProxy.session_https_only ? "true (Secure cookies)" : "false (HTTP allowed)";
            },
            get reverseProxyDetectedOrigin() {
                const rp = this.reverseProxy;
                if (!rp.request_host) return rp.request_scheme || "unknown";
                return `${rp.request_scheme || "http"}://${rp.request_host}`;
            },
            get reverseProxyTrustedText() {
                const rp = this.reverseProxy;
                if (rp.proxy_headers_trusted === false) return "No (ignored by Uvicorn)";
                if (rp.saw_x_forwarded_proto || rp.saw_x_forwarded_for) return "Yes";
                return "No proxy headers seen";
            },
            async copyOidcRedirectUri() {
                const uri = this.reverseProxy.oidc_redirect_uri || "";
                if (!uri) return;
                try {
                    await navigator.clipboard.writeText(uri);
                    notify("Copied OIDC Redirect URI!");
                } catch (_err) {
                    notify(uri);
                }
            },
            triggerLogoUpload() {
                if (this.$refs.logoInput) this.$refs.logoInput.click();
            },
            triggerFaviconUpload() {
                if (this.$refs.faviconInput) this.$refs.faviconInput.click();
            },
            saveTypedAuthentikToken() {
                this.saveAuthentikToken(this.authentikTokenInput);
            },
            clearAuthentikToken() {
                this.saveAuthentikToken("");
            },
            saveTypedAuthentikWebhookSecret() {
                this.saveAuthentikWebhookSecret(this.authentikWebhookSecretInput);
            },
            clearAuthentikWebhookSecret() {
                this.saveAuthentikWebhookSecret("");
            },
            async saveAuthentikWebhookSecret(secretValue) {
                this.savingWebhookSecret = true;
                try {
                    const res = await apiFetch("/api/admin/settings/authentik-webhook-secret", {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ secret: String(secretValue || "") }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        this.sysSettings = { ...this.sysSettings, ...data };
                        this.authentikWebhookSecretInput = "";
                        notify(data.authentik_webhook_configured ? "Authentik webhook secret saved (encrypted)." : "UI Authentik webhook secret cleared.");
                    } else {
                        notify(await readErrorDetail(res, "Failed to update webhook secret."), "error");
                    }
                } finally {
                    this.savingWebhookSecret = false;
                }
            },

            async loadAll() {
                this.authentikTestResult = null;
                const [bRes, sRes] = await Promise.all([
                    apiFetch("/api/admin/branding"),
                    apiFetch("/api/admin/settings"),
                ]);
                if (bRes.ok) {
                    const b = await bRes.json();
                    this.brandingState = b;
                    this.appNameInput = b.app_name || "OpenSigWeave";
                    this.appColorInput = b.app_color || "#60a5fa";
                }
                if (sRes.ok) {
                    const s = await sRes.json();
                    this.sysSettings = s;
                    this.quotaForm = {
                        maxFileMb: Number((s.upload_max_file_bytes / (1024 * 1024)).toFixed(2)),
                        maxUserCount: Number(s.upload_max_count_per_user || 0),
                        maxUserTotalMb: Math.round(s.upload_max_user_total_bytes / (1024 * 1024)),
                        maxDomainTotalMb: Math.round(s.upload_max_domain_total_bytes / (1024 * 1024)),
                        auditLogRetentionDays: Number(s.audit_log_retention_days || 0),
                    };
                }
            },

            async saveBrandingText() {
                this.savingText = true;
                try {
                    const res = await apiFetch("/api/admin/branding", {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ app_name: this.appNameInput, app_color: this.appColorInput }),
                    });
                    if (res.ok) {
                        const updated = await res.json();
                        this.brandingState = { ...this.brandingState, ...updated };
                        window.dispatchEvent(new CustomEvent("branding-updated", { detail: updated }));
                        notify("Branding settings updated!");
                    } else {
                        notify(await readErrorDetail(res, "Failed to update branding."), "error");
                    }
                } finally {
                    this.savingText = false;
                }
            },

            async uploadLogo(event) {
                const file = event.target.files[0];
                if (!file) return;
                const form = new FormData();
                form.append("file", file);
                const res = await apiFetch("/api/admin/branding/logo", { method: "POST", body: form });
                event.target.value = "";
                if (res.ok) {
                    const updated = await res.json();
                    this.brandingState = { ...this.brandingState, ...updated };
                    window.dispatchEvent(new CustomEvent("branding-updated", { detail: updated }));
                    notify("Logo updated!");
                } else {
                    notify(await readErrorDetail(res, "Logo upload failed."), "error");
                }
            },

            async resetLogo() {
                const res = await apiFetch("/api/admin/branding/logo", { method: "DELETE" });
                if (res.ok) {
                    const updated = await res.json();
                    this.brandingState = { ...this.brandingState, ...updated };
                    window.dispatchEvent(new CustomEvent("branding-updated", { detail: updated }));
                    notify("Logo removed!");
                } else {
                    notify(await readErrorDetail(res, "Failed to remove logo."), "error");
                }
            },

            async uploadFavicon(event) {
                const file = event.target.files[0];
                if (!file) return;
                const form = new FormData();
                form.append("file", file);
                const res = await apiFetch("/api/admin/branding/favicon", { method: "POST", body: form });
                event.target.value = "";
                if (res.ok) {
                    const updated = await res.json();
                    this.brandingState = { ...this.brandingState, ...updated };
                    window.dispatchEvent(new CustomEvent("branding-updated", { detail: updated }));
                    notify("Favicon updated!");
                } else {
                    notify(await readErrorDetail(res, "Favicon upload failed."), "error");
                }
            },

            async resetFavicon() {
                const res = await apiFetch("/api/admin/branding/favicon", { method: "DELETE" });
                if (res.ok) {
                    const updated = await res.json();
                    this.brandingState = { ...this.brandingState, ...updated };
                    window.dispatchEvent(new CustomEvent("branding-updated", { detail: updated }));
                    notify("Favicon removed!");
                } else {
                    notify(await readErrorDetail(res, "Failed to remove favicon."), "error");
                }
            },

            async saveSystemSettings() {
                this.savingSys = true;
                try {
                    const payload = {
                        domain_admin_audit_log_enabled: Boolean(this.sysSettings.domain_admin_audit_log_enabled),
                        plus_address_handling_enabled: Boolean(this.sysSettings.plus_address_handling_enabled),
                        plus_address_fallback_override: Boolean(this.sysSettings.plus_address_fallback_override),
                        plus_address_preserve_tag_in_email_var: Boolean(this.sysSettings.plus_address_preserve_tag_in_email_var),
                        upload_max_file_bytes: Math.round(Number(this.quotaForm.maxFileMb || 1) * 1024 * 1024),
                        upload_max_count_per_user: Math.max(0, Math.round(Number(this.quotaForm.maxUserCount || 0))),
                        upload_max_user_total_bytes: Math.round(Number(this.quotaForm.maxUserTotalMb || 10) * 1024 * 1024),
                        upload_max_domain_total_bytes: Math.round(Number(this.quotaForm.maxDomainTotalMb || 50) * 1024 * 1024),
                        audit_log_retention_days: Math.max(0, Math.round(Number(this.quotaForm.auditLogRetentionDays || 0))),
                    };
                    const res = await apiFetch("/api/admin/settings", {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(payload),
                    });
                    if (res.ok) {
                        const saved = await res.json();
                        this.sysSettings = { ...this.sysSettings, ...saved };
                        window.dispatchEvent(new CustomEvent("settings-updated", { detail: saved }));
                        notify("Global settings & quotas saved!");
                    } else {
                        notify(await readErrorDetail(res, "Failed to save settings."), "error");
                    }
                } finally {
                    this.savingSys = false;
                }
            },

            async saveAuthentikToken(tokenValue) {
                this.savingToken = true;
                try {
                    const res = await apiFetch("/api/admin/settings/authentik-token", {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ token: String(tokenValue || "") }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        this.sysSettings = { ...this.sysSettings, ...data };
                        this.authentikTokenInput = "";
                        this.authentikTestResult = null;
                        notify(data.authentik_token_configured ? "Authentik API token saved (encrypted)." : "UI Authentik API token cleared.");
                    } else {
                        notify(await readErrorDetail(res, "Failed to update Authentik token."), "error");
                    }
                } finally {
                    this.savingToken = false;
                }
            },

            async testAuthentikConnection() {
                this.testingAuthentik = true;
                this.authentikTestResult = null;
                try {
                    const payload = {};
                    if (this.authentikTokenInput.trim()) {
                        payload.token = this.authentikTokenInput.trim();
                    }
                    const res = await apiFetch("/api/admin/settings/test-authentik", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(payload),
                    });
                    if (res.ok) {
                        this.authentikTestResult = await res.json();
                    } else {
                        const msg = await readErrorDetail(res, "Authentik connection test failed.");
                        this.authentikTestResult = { ok: false, detail: msg };
                    }
                } finally {
                    this.testingAuthentik = false;
                }
            },
        };
    };

    function backupsPanel() {
        return {
            backups: [],
            schedule: { enabled: false, frequency: "daily", hour_utc: 3, weekday: 0, interval_hours: 24, retention_count: 7, last_run_at: "" },
            brandingWritable: true,
            creating: false,
            savingSchedule: false,
            encModalOpen: false,
            encPass1: "",
            encPass2: "",
            encIncludeEnv: true,
            exportingEnc: false,
            selectedRestoreFile: null,
            uploadPassphrase: "",
            restoreBranding: true,
            restoreEnv: false,
            restoreConfirmOpen: false,
            restoreMode: "",
            restoreStoredName: "",
            restoreTargetLabel: "",
            restoreConfirmWord: "",
            restoring: false,
            inspecting: false,
            inspectedBackup: null,
            inspectedLabel: "",
            envManualOpen: false,
            envManualText: "",

            get lastRunDisplay() {
                return `Last run: ${this.schedule.last_run_at || "Never"}`;
            },
            get inspectedEncryptionText() {
                if (!this.inspectedBackup) return "";
                return (this.inspectedBackup.encrypted ? "Encrypted" : "Plaintext") + (this.inspectedBackup.has_env ? " + .env" : "");
            },
            get inspectedCountsText() {
                if (!this.inspectedBackup) return "";
                return `${this.inspectedBackup.domain_count} dom / ${this.inspectedBackup.override_count} ovr / ${this.inspectedBackup.asset_count} ast`;
            },
            get inspectedDelegatedText() {
                if (!this.inspectedBackup) return "";
                return `${this.inspectedBackup.delegated_user_count} usr / ${(this.inspectedBackup.branding_files || []).length} brand`;
            },
            formatBackupSize(bytes) {
                return formatBytes(bytes);
            },
            backupVersionLabel(bak) {
                return `v${bak.app_version} (schema v${bak.schema_version})`;
            },
            backupDownloadUrl(filename) {
                return `/api/admin/backups/${encodeURIComponent(filename)}/download`;
            },
            dismissInspected() {
                this.inspectedBackup = null;
            },
            closeEncModal() {
                this.encModalOpen = false;
            },
            closeRestoreConfirm() {
                this.restoreConfirmOpen = false;
            },
            confirmDeleteBackup(filename) {
                this.$dispatch("open-confirm", { action: "delete-backup", targetId: filename, label: filename });
            },
            inspectStoredRow(bak) {
                this.inspectStored(bak.filename);
            },
            restoreStoredRow(bak) {
                this.requestRestoreStored(bak.filename);
            },
            deleteStoredRow(bak) {
                this.confirmDeleteBackup(bak.filename);
            },

            async init() {
                window.addEventListener("backups-updated", () => this.fetchOverview());
            },

            async fetchOverview() {
                const res = await apiFetch("/api/admin/backups");
                if (res.ok) {
                    const data = await res.json();
                    this.backups = data.backups || [];
                    this.schedule = data.schedule || this.schedule;
                    this.brandingWritable = Boolean(data.branding_writable);
                }
            },

            async createBackup() {
                this.creating = true;
                try {
                    const res = await apiFetch("/api/admin/backups", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ trigger: "manual" }),
                    });
                    if (res.ok) {
                        notify("Backup snapshot created!");
                        await this.fetchOverview();
                    } else {
                        notify(await readErrorDetail(res, "Failed to create backup."), "error");
                    }
                } finally {
                    this.creating = false;
                }
            },

            openEncryptedExportModal() {
                this.encPass1 = "";
                this.encPass2 = "";
                this.encIncludeEnv = true;
                this.encModalOpen = true;
            },

            async downloadEncryptedExport() {
                if (this.encPass1.length < 12) {
                    notify("Passphrase must be at least 12 characters long.", "error");
                    return;
                }
                if (this.encPass1 !== this.encPass2) {
                    notify("Passphrases do not match.", "error");
                    return;
                }
                this.exportingEnc = true;
                try {
                    const res = await apiFetch("/api/admin/backups/export-encrypted", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ passphrase: this.encPass1, include_env: this.encIncludeEnv }),
                    });
                    if (!res.ok) {
                        notify(await readErrorDetail(res, "Failed to generate encrypted backup."), "error");
                        return;
                    }
                    const blob = await res.blob();
                    const disp = res.headers.get("content-disposition") || "";
                    const match = disp.match(/filename="([^"]+)"/);
                    const fname = match ? match[1] : "opensigweave-backup.oswbak.enc";
                    const dlUrl = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = dlUrl;
                    a.download = fname;
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    URL.revokeObjectURL(dlUrl);
                    this.encModalOpen = false;
                    notify("Encrypted backup downloaded!");
                } finally {
                    this.exportingEnc = false;
                }
            },

            async saveSchedule() {
                this.savingSchedule = true;
                try {
                    const res = await apiFetch("/api/admin/backups/schedule", {
                        method: "PUT",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify(this.schedule),
                    });
                    if (res.ok) {
                        notify("Backup schedule saved!");
                        await this.fetchOverview();
                    } else {
                        notify(await readErrorDetail(res, "Failed to save backup schedule."), "error");
                    }
                } finally {
                    this.savingSchedule = false;
                }
            },

            onRestoreFileSelected(event) {
                this.selectedRestoreFile = event.target.files[0] || null;
            },

            requestRestoreUploaded() {
                if (!this.selectedRestoreFile) return;
                this.restoreMode = "upload";
                this.restoreStoredName = "";
                this.restoreTargetLabel = this.selectedRestoreFile.name;
                this.restoreConfirmWord = "";
                this.restoreConfirmOpen = true;
            },

            requestRestoreStored(filename) {
                this.restoreMode = "stored";
                this.restoreStoredName = filename;
                this.restoreTargetLabel = filename;
                this.restoreConfirmWord = "";
                this.restoreConfirmOpen = true;
            },

            async executeConfirmedRestore() {
                if (this.restoreConfirmWord !== "RESTORE") return;
                this.restoring = true;
                try {
                    const form = new FormData();
                    if (this.restoreMode === "upload" && this.selectedRestoreFile) {
                        form.append("file", this.selectedRestoreFile);
                        if (this.uploadPassphrase) form.append("passphrase", this.uploadPassphrase);
                        form.append("restore_branding", this.restoreBranding ? "true" : "false");
                        form.append("restore_env", this.restoreEnv ? "true" : "false");
                    } else {
                        form.append("stored_filename", this.restoreStoredName);
                        form.append("restore_branding", "true");
                        form.append("restore_env", "false");
                    }
                    const res = await apiFetch("/api/admin/backups/restore", { method: "POST", body: form });
                    if (res.ok) {
                        const data = await res.json();
                        this.restoreConfirmOpen = false;
                        this.selectedRestoreFile = null;
                        this.inspectedBackup = null;
                        this.inspectedLabel = "";
                        if (this.$refs.restoreFileInput) this.$refs.restoreFileInput.value = "";
                        notify(`Restore completed (safety snapshot: ${data.pre_restore_backup})`);
                        if (Array.isArray(data.warnings)) {
                            for (const w of data.warnings) {
                                notify(w, "error");
                            }
                        }
                        if (data.env_manual_required && data.env_text) {
                            this.envManualText = data.env_text;
                            this.envManualOpen = true;
                        }
                        await this.fetchOverview();
                        window.dispatchEvent(new CustomEvent("domain-updated"));
                        window.dispatchEvent(new CustomEvent("assets-updated"));
                    } else {
                        notify(await readErrorDetail(res, "Backup restore failed."), "error");
                    }
                } finally {
                    this.restoring = false;
                }
            },

            async copyManualEnv() {
                try {
                    await navigator.clipboard.writeText(this.envManualText);
                    notify("Copied decrypted .env contents!");
                } catch (_err) {
                    notify("Select the text area and copy manually.", "error");
                }
            },

            closeEnvManualModal() {
                this.envManualText = "";
                this.envManualOpen = false;
            },

            async inspectUploaded() {
                if (!this.selectedRestoreFile) return;
                this.inspecting = true;
                try {
                    const form = new FormData();
                    form.append("file", this.selectedRestoreFile);
                    if (this.uploadPassphrase) form.append("passphrase", this.uploadPassphrase);
                    const res = await apiFetch("/api/admin/backups/inspect", { method: "POST", body: form });
                    if (res.ok) {
                        this.inspectedBackup = await res.json();
                        this.inspectedLabel = this.selectedRestoreFile.name;
                    } else {
                        notify(await readErrorDetail(res, "Failed to inspect uploaded backup."), "error");
                    }
                } finally {
                    this.inspecting = false;
                }
            },

            async inspectStored(filename) {
                if (!filename) return;
                this.inspecting = true;
                try {
                    const form = new FormData();
                    form.append("stored_filename", filename);
                    const res = await apiFetch("/api/admin/backups/inspect", { method: "POST", body: form });
                    if (res.ok) {
                        this.inspectedBackup = await res.json();
                        this.inspectedLabel = filename;
                    } else {
                        notify(await readErrorDetail(res, "Failed to inspect backup archive."), "error");
                    }
                } finally {
                    this.inspecting = false;
                }
            },
        };
    };

    function updatesPanel() {
        return {
            status: { deploy_mode: bootstrap.deployMode || "bare_metal", current_version: `v${bootstrap.appVersion || "3.4.0"}`, capabilities: {}, execution: {} },
            selectedChannel: "stable",
            checking: false,
            applying: false,
            pollingRestart: false,
            updateCompleted: false,
            updatePollMessage: "",

            get shortRunningCommit() {
                return this.status.running_commit ? ` (${String(this.status.running_commit).slice(0, 7)})` : "";
            },
            get statusHeadlineText() {
                return this.status.update_available
                    ? `Update Available: ${this.status.latest_label}`
                    : `Up to Date (${this.status.latest_label || this.status.current_version})`;
            },
            get publishedAtText() {
                return `Published: ${this.status.published_at || ""}`;
            },
            get updateButtonLabel() {
                if (this.applying) return "Queuing Update...";
                if (this.pollingRestart) return "Restarting...";
                return `Update to ${this.status.latest_label || ""}`;
            },
            get dockerTagHint() {
                return this.status.latest_ref || "the new version";
            },
            checkUpdatesNow() {
                this.fetchStatus(true);
            },
            loadUpdatesStatus() {
                this.fetchStatus(false);
            },

            async fetchStatus(forceCheck = false) {
                this.checking = true;
                try {
                    const url = forceCheck
                        ? `/api/admin/updates/check?channel=${encodeURIComponent(this.selectedChannel)}`
                        : "/api/admin/updates/status";
                    const method = forceCheck ? "POST" : "GET";
                    const res = await apiFetch(url, { method });
                    if (res.ok) {
                        const data = await res.json();
                        this.status = data;
                        this.selectedChannel = data.saved_channel || data.channel || "stable";
                    } else {
                        notify(await readErrorDetail(res, "Failed to check updates."), "error");
                    }
                } finally {
                    this.checking = false;
                }
            },

            async saveChannel() {
                const res = await apiFetch("/api/admin/updates/settings", {
                    method: "PUT",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ channel: this.selectedChannel }),
                });
                if (res.ok) {
                    notify(`Update channel set to ${this.selectedChannel}`);
                    await this.fetchStatus(true);
                } else {
                    notify(await readErrorDetail(res, "Failed to change update channel."), "error");
                    await this.fetchStatus(false);
                }
            },

            async copyCommand() {
                const cmd = "docker compose pull && docker compose up -d";
                try {
                    await navigator.clipboard.writeText(cmd);
                    notify("Copied Docker update command!");
                } catch (_err) {
                    notify(cmd);
                }
            },

            async applyUpdate() {
                if (!this.status.latest_ref) return;
                this.applying = true;
                this.updateCompleted = false;
                try {
                    const res = await apiFetch("/api/admin/updates/apply", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            channel: this.status.channel,
                            target_ref: this.status.latest_ref,
                        }),
                    });
                    if (res.ok) {
                        const data = await res.json();
                        notify(`Update queued (pre-update backup: ${data.pre_update_backup}).`);
                        this.startRestartPoll();
                    } else {
                        notify(await readErrorDetail(res, "Failed to apply update."), "error");
                    }
                } finally {
                    this.applying = false;
                }
            },

            reloadPage() {
                window.location.reload();
            },

            async startRestartPoll() {
                this.pollingRestart = true;
                this.updateCompleted = false;
                this.updatePollMessage = "Update triggered. Waiting for updater and service restart...";
                let sawDown = false;
                for (let attempt = 1; attempt <= 24; attempt++) {
                    await new Promise((resolve) => setTimeout(resolve, 2500));
                    try {
                        const hRes = await fetch("/healthz", { cache: "no-store" });
                        if (!hRes.ok) {
                            sawDown = true;
                            this.updatePollMessage = `Service restarting (check ${attempt}/24)...`;
                            continue;
                        }
                        if (sawDown || attempt >= 4) {
                            const sRes = await apiFetch("/api/admin/updates/status");
                            if (sRes.ok) {
                                const data = await sRes.json();
                                this.status = data;
                                const execInfo = data.execution || {};
                                const execState = String(execInfo.state || "").toLowerCase();
                                const stillRunning = Boolean(execInfo.pending || execState === "running" || execState === "queued");
                                if (!stillRunning) {
                                    this.pollingRestart = false;
                                    if (execState === "failed" || execState === "rolled_back") {
                                        this.updateCompleted = false;
                                        this.updatePollMessage = execInfo.message || "Update failed or rolled back. Check updater logs.";
                                        notify(this.updatePollMessage, "error");
                                    } else {
                                        this.updateCompleted = true;
                                        this.updatePollMessage = execInfo.message || `Update finished (${data.current_version || "ready"}). Reload the portal to load updated UI assets.`;
                                    }
                                    return;
                                }
                            }
                        }
                        this.updatePollMessage = `Updater running, waiting for restart completion (${attempt}/24)...`;
                    } catch (_err) {
                        sawDown = true;
                        this.updatePollMessage = `Connection closed during service restart — waiting for OpenSigWeave to come back (${attempt}/24)...`;
                    }
                }
                this.pollingRestart = false;
                this.updatePollMessage = "Restart check timed out after 60s. Click Check Now or refresh manually to inspect status.";
            },
        };
    };

    function confirmModal() {
        return {
            show: false,
            domain: null,
            action: "",
            targetId: null,
            targetEmail: null,
            title: "",
            message: "",
            destructive: false,
            loadingUsage: false,
            assetUsage: null,
            get assetUsageTitle() {
                return `In-Use Warning: referenced by ${this.assetUsage ? this.assetUsage.total_references : 0} signature(s).`;
            },
            get assetUsageCounts() {
                const u = this.assetUsage || {};
                return `Templates: ${u.domain_template_count || 0} · Footers: ${u.domain_footer_count || 0} · User Overrides: ${u.user_override_count || 0}`;
            },
            get assetUsageDomains() {
                const d = (this.assetUsage && this.assetUsage.domain_names) || [];
                return `Domains: ${d.join(", ")}`;
            },
            close() {
                this.show = false;
            },
            confirm() {
                this.$dispatch("confirm-action", {
                    domain: this.domain,
                    action: this.action,
                    targetId: this.targetId,
                    targetEmail: this.targetEmail,
                });
                this.show = false;
            },
            open(detail) {
                this.show = true;
                this.action = detail.action;
                this.domain = detail.domain || null;
                this.targetId = detail.targetId || null;
                this.targetEmail = detail.targetEmail || null;
                this.loadingUsage = false;
                this.assetUsage = null;
                this.destructive = [
                    "delete",
                    "clear-user",
                    "clear-admin",
                    "delete-asset",
                    "delete-access-user",
                    "delete-backup",
                ].includes(this.action);

                if (this.action === "toggle") {
                    this.title = `${this.domain.is_active ? "Disable" : "Enable"} Domain?`;
                    this.message = `Are you sure you want to ${this.domain.is_active ? "disable" : "enable"} ${this.domain.domain_name}?`;
                } else if (this.action === "delete") {
                    this.title = "Delete Domain?";
                    this.message = `Delete ${this.domain.domain_name} and all user overrides and domain assets for this domain permanently?`;
                } else if (this.action === "clear-user") {
                    this.title = "Clear Custom Signature?";
                    this.message = `Clear custom signature for ${this.targetEmail || "this address"} and revert to the domain's default template?`;
                } else if (this.action === "clear-admin") {
                    this.title = "Clear User Override?";
                    this.message = "Permanently delete this user's custom signature override?";
                } else if (this.action === "delete-asset") {
                    this.title = "Delete Hosted Asset?";
                    this.message = `Permanently delete "${detail.label}"? Any emails using its URL will stop loading it.`;
                } else if (this.action === "restore-revision") {
                    this.title = "Restore Template Revision?";
                    this.message = `Restore ${this.domain.domain_name} master template, footer, and custom attributes to revision (${detail.label})?`;
                } else if (this.action === "delete-access-user") {
                    this.title = "Remove Delegated Access?";
                    this.message = `Revoke all delegated domain admin and multi-signature permissions for ${detail.label}?`;
                } else if (this.action === "delete-backup") {
                    this.title = "Delete Backup Archive?";
                    this.message = `Permanently delete backup file "${detail.label}" from server storage?`;
                }

                if (this.action === "delete-asset" && this.targetId) {
                    const assetId = this.targetId;
                    this.loadingUsage = true;
                    apiFetch(`/api/assets/${assetId}/usage`)
                        .then(async (res) => {
                            if (res.ok && this.show && this.action === "delete-asset" && this.targetId === assetId) {
                                this.assetUsage = await res.json();
                            }
                        })
                        .catch(() => {})
                        .finally(() => {
                            if (this.targetId === assetId) {
                                this.loadingUsage = false;
                            }
                        });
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
            notify(await readErrorDetail(res, "Failed to register domain."), "error");
        }
    });

    window.addEventListener("confirm-action", async (e) => {
        const { domain, action, targetId, targetEmail } = e.detail;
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
                    embed_inline_images: Boolean(domain.embed_inline_images),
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
            const query = targetEmail ? `?email=${encodeURIComponent(targetEmail)}` : "";
            const res = await apiFetch(`/api/my-signature${query}`, { method: "DELETE" });
            if (res.ok) {
                setEditorContent("personal", "");
                notify("Signature cleared and reverted to domain default!");
            } else {
                notify(await readErrorDetail(res, "Failed to clear signature."), "error");
            }
        } else if (action === "clear-admin") {
            const res = await apiFetch(`/api/admin/overrides/${targetId}`, { method: "DELETE" });
            if (res.ok) {
                notify("User override deleted.");
                window.dispatchEvent(new CustomEvent("refresh-admin-overrides"));
            }
        } else if (action === "delete-asset") {
            const res = await apiFetch(`/api/assets/${targetId}`, { method: "DELETE" });
            if (res.ok) {
                notify("Asset deleted.");
                window.dispatchEvent(new CustomEvent("assets-updated"));
            } else {
                notify(await readErrorDetail(res, "Failed to delete asset."), "error");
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
        } else if (action === "delete-access-user") {
            const res = await apiFetch(`/api/admin/access-control/${targetId}`, { method: "DELETE" });
            if (res.ok) {
                notify("Delegated user removed.");
                window.dispatchEvent(new CustomEvent("access-updated"));
            } else {
                notify(await readErrorDetail(res, "Failed to remove user."), "error");
            }
        } else if (action === "delete-backup") {
            const res = await apiFetch(`/api/admin/backups/${encodeURIComponent(targetId)}`, { method: "DELETE" });
            if (res.ok) {
                notify("Backup archive deleted.");
                window.dispatchEvent(new CustomEvent("backups-updated"));
            } else {
                notify(await readErrorDetail(res, "Failed to delete backup."), "error");
            }
        }
    });

    document.addEventListener("alpine:init", () => {
        if (!window.Alpine || typeof window.Alpine.data !== "function") return;
        window.Alpine.data("appShell", appShell);
        window.Alpine.data("toastManager", toastManager);
        window.Alpine.data("rawHtmlToggle", rawHtmlToggle);
        window.Alpine.data("editorGuideModal", editorGuideModal);
        window.Alpine.data("addDomainModal", addDomainModal);
        window.Alpine.data("personalAssetsPanel", personalAssetsPanel);
        window.Alpine.data("domainManager", domainManager);
        window.Alpine.data("domainSettingsModal", domainSettingsModal);
        window.Alpine.data("sanitizerModal", sanitizerModal);
        window.Alpine.data("previewModal", previewModal);
        window.Alpine.data("imagePickerModal", imagePickerModal);
        window.Alpine.data("dryRunPanel", dryRunPanel);
        window.Alpine.data("assetsPanel", assetsPanel);
        window.Alpine.data("assetMetaModal", assetMetaModal);
        window.Alpine.data("imageEditorModal", imageEditorModal);
        window.Alpine.data("auditPanel", auditPanel);
        window.Alpine.data("accessControlPanel", accessControlPanel);
        window.Alpine.data("brandingSettingsPanel", brandingSettingsPanel);
        window.Alpine.data("backupsPanel", backupsPanel);
        window.Alpine.data("updatesPanel", updatesPanel);
        window.Alpine.data("confirmModal", confirmModal);
    });
})();
