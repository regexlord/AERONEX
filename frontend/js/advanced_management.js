(function () {
    "use strict";

    function mount(host, options = {}) {
        if (!(host instanceof HTMLElement)) {
            throw new TypeError("Management host required");
        }

        const t = value => String(
            typeof options.translate === "function"
                ? options.translate(value) : value
        );

        let disposed = false;
        let busy = false;
        let users = [];
        let departments = [];
        let history = null;
        let generation = 0;

        function el(tag, value, cls) {
            const node = document.createElement(tag);
            if (value !== undefined && value !== null) {
                node.textContent = String(value);
            }
            if (cls) node.className = cls;
            return node;
        }

        function input(type, maxLength) {
            const node = el("input");
            node.type = type;
            if (maxLength) node.maxLength = maxLength;
            return node;
        }

        function select() {
            return el("select");
        }

        function choices(node, entries, placeholder) {
            node.replaceChildren();
            if (placeholder !== undefined) {
                const option = el("option", t(placeholder));
                option.value = "";
                node.append(option);
            }
            for (const [value, label] of entries) {
                const option = el("option", label);
                option.value = String(value);
                node.append(option);
            }
        }

        function field(label, control) {
            const node = el("label", null, "ax-v5-field");
            node.append(el("span", t(label)), control);
            return node;
        }

        function button(label, action) {
            const node = el("button", t(label));
            node.type = "button";
            node.addEventListener("click", () => execute(action));
            return node;
        }

        async function api(path, body) {
            if (disposed) throw new Error("Panel closed");

            const options = {
                method: body === undefined ? "GET" : "POST",
                credentials: "same-origin",
                cache: "no-store",
                headers: { Accept: "application/json" }
            };

            if (body !== undefined) {
                options.headers["Content-Type"] = "application/json";
                options.body = JSON.stringify(body);
            }

            const response = await fetch(path, options);

            if (!response.ok) {
                const error = new Error(
                    ({
                        400: "Invalid request.",
                        401: "Session expired.",
                        403: "Access denied.",
                        404: "Resource unavailable.",
                        409: "Operation conflicts with current state.",
                        413: "Request too large.",
                        422: "Check supplied values."
                    })[response.status] || "Operation unavailable."
                );
                error.status = response.status;
                throw error;
            }

            return response.json();
        }

        const panel = el("section", null, "ax-v5-management");
        const notice = el("p", "", "ax-v5-notice");
        notice.setAttribute("role", "status");

        const content = el("div", null, "ax-v5-content");
        content.hidden = true;

        const userSelect = select();
        const departmentSelect = select();
        const membershipSelect = select();

        const departmentName = input("text", 120);
        const departmentDescription = el("textarea");
        departmentDescription.maxLength = 2000;

        const origin = select();
        choices(origin, [
            ["individual", t("Individual")],
            ["department", t("Department")]
        ]);

        const effect = select();
        choices(effect, [
            ["ALLOW", "ALLOW"],
            ["DENY", "DENY"]
        ]);

        const scope = select();
        choices(scope, [
            ["category", t("Category")],
            ["branch", t("Branch")],
            ["record", t("Record")]
        ]);

        const category = select();
        choices(category, [
            "document", "catalog", "image",
            "aircraft", "component", "topic"
        ].map(value => [value, t(value)]));

        const target = input("text", 512);
        const reason = el("textarea");
        reason.maxLength = 2000;

        const description = el("textarea");
        description.maxLength = 2000;

        const expiration = input("datetime-local");

        const revokeReason = el("textarea");
        revokeReason.maxLength = 2000;

        const historyHost = el("div", null, "ax-v5-history");
        const subjectInfo = el("p", "");

        function clearHistory() {
            history = null;
            historyHost.replaceChildren();
            subjectInfo.textContent = "";
            revokeReason.value = "";
        }

        function clearProtected() {
            generation += 1;
            clearHistory();
            users = [];
            departments = [];
            userSelect.replaceChildren();
            departmentSelect.replaceChildren();
            membershipSelect.replaceChildren();
            departmentName.value = "";
            departmentDescription.value = "";
            target.value = "";
            reason.value = "";
            description.value = "";
            expiration.value = "";
            content.hidden = true;
        }

        function selectedDepartment() {
            return departments.find(
                item => item.department_id === departmentSelect.value
            );
        }

        function syncDepartment() {
            const item = selectedDepartment();
            departmentName.value = item ? item.name : "";
            departmentDescription.value = item ? item.description : "";
        }

        function syncScope() {
            category.hidden = scope.value !== "category";
            target.hidden = scope.value === "category";

            if (category.parentElement) {
                category.parentElement.hidden =
                    scope.value !== "category";
            }

            if (target.parentElement) {
                target.parentElement.hidden =
                    scope.value === "category";
            }
            target.value = "";
            target.placeholder = scope.value === "record"
                ? t("Numeric record ID")
                : t("Exact uppercase topic code");
        }

        async function execute(action) {
            if (disposed || busy) return;

            busy = true;
            notice.textContent = t("Processing...");
            panel.setAttribute("aria-busy", "true");

            const controls = Array.from(
                panel.querySelectorAll("button,input,select,textarea")
            );

            const previous = controls.map(node => node.disabled);
            controls.forEach(node => { node.disabled = true; });

            try {
                await action();
                if (!disposed) notice.textContent = t("Ready.");
            } catch (error) {
                if (!disposed) {
                    if (error.status === 401 || error.status === 403) {
                        clearProtected();
                    }
                    notice.textContent = t(error.message);
                }
            } finally {
                busy = false;
                if (!disposed) {
                    panel.removeAttribute("aria-busy");
                    controls.forEach((node, index) => {
                        node.disabled = previous[index];
                    });
                }
            }
        }

        async function loadHistory() {
            clearHistory();

            const username = userSelect.value;
            if (!username) return;

            const token = ++generation;

            const result = await api(
                "/api/management/permissions/history/" +
                encodeURIComponent(username)
            );

            if (disposed || token !== generation ||
                username !== userSelect.value) return;

            if (!result || !result.subject ||
                result.subject.username !== username ||
                !Array.isArray(result.individual_permissions) ||
                !Array.isArray(result.department_permissions) ||
                result.effective_access_evaluated !== false) {
                throw new Error("Invalid permission response.");
            }

            history = result;
            subjectInfo.textContent = [
                result.subject.username,
                result.subject.role,
                result.department
                    ? result.department.name : t("No department")
            ].join(" | ");

            membershipSelect.value = result.department
                ? result.department.department_id : "";

            renderHistory();
        }

        async function refresh() {
            try {
                await refreshInternal();
            } catch (error) {
                if (!disposed) clearProtected();
                throw error;
            }
        }

        async function refreshInternal() {
            const identity = await api("/api/me");

            if (disposed) return;

            if (!identity || identity.role !== "01") {
                const error = new Error("Access denied.");
                error.status = 403;
                throw error;
            }

            const result = await Promise.all([
                api("/api/users"),
                api("/api/management/departments")
            ]);

            if (disposed) return;

            if (!Array.isArray(result[0]) ||
                !result[1] ||
                !Array.isArray(result[1].departments)) {
                throw new Error("Invalid management response.");
            }

            const previousUser = userSelect.value;
            const previousDepartment = departmentSelect.value;

            users = result[0];
            departments = result[1].departments;

            choices(userSelect, users.map(user => [
                user.name,
                user.name + " | " + user.role +
                (user.active ? "" : " | " + t("Inactive"))
            ]), "Select user");

            choices(departmentSelect, departments.map(item => [
                item.department_id,
                item.name + (item.is_active ? "" : " | " + t("Inactive"))
            ]), "Select department");

            choices(membershipSelect, departments
                .filter(item => item.is_active)
                .map(item => [item.department_id, item.name]),
                "No department");

            userSelect.value = previousUser;
            departmentSelect.value = previousDepartment;

            syncDepartment();
            clearHistory();
            content.hidden = false;

            await loadHistory();
        }

        async function createDepartment() {
            const name = departmentName.value.trim();
            if (!name) throw new Error("Department name required.");

            await api("/api/management/departments/create", {
                name,
                description: departmentDescription.value.trim()
            });

            await refresh();
        }

        async function editDepartment() {
            const item = selectedDepartment();
            if (!item) throw new Error("Select department.");

            const name = departmentName.value.trim();
            if (!name) throw new Error("Department name required.");

            await api("/api/management/departments/edit", {
                department_id: item.department_id,
                name,
                description: departmentDescription.value.trim()
            });

            await refresh();
        }

        async function toggleDepartment() {
            const item = selectedDepartment();
            if (!item) throw new Error("Select department.");

            if (!window.confirm(
                t("Confirm department status change?") +
                "\n" + item.name
            )) return;

            await api("/api/management/departments/status", {
                department_id: item.department_id,
                active: !item.is_active
            });

            await refresh();
        }

        function requireSubject() {
            if (!history ||
                history.subject.username !== userSelect.value) {
                throw new Error("Select and load a user.");
            }
            return history.subject;
        }

        async function changeMembership(remove) {
            const subject = requireSubject();
            const departmentId = remove ? null : membershipSelect.value;

            if (!remove && !departmentId) {
                throw new Error("Select active department.");
            }

            if (!window.confirm(
                t("Confirm membership change?") +
                "\n" + subject.username +
                "\n" + subject.user_id
            )) return;

            await api("/api/management/departments/membership", {
                user_id: subject.user_id,
                department_id: departmentId
            });

            await refresh();
        }

        async function grant() {
            let subjectId;
            let subjectLabel;

            if (origin.value === "individual") {
                const subject = requireSubject();

                if (subject.role !== "03" || !subject.is_active) {
                    throw new Error("Active limited user required.");
                }

                subjectId = subject.user_id;
                subjectLabel = subject.username;
            } else {
                const item = selectedDepartment();

                if (!item || !item.is_active) {
                    throw new Error("Active department required.");
                }

                subjectId = item.department_id;
                subjectLabel = item.name;
            }

            const value = scope.value === "category"
                ? category.value : target.value.trim();

            if (scope.value === "record" &&
                (!/^[1-9][0-9]{0,18}$/.test(value) ||
                 BigInt(value) > 9223372036854775807n)) {
                throw new Error("Invalid record ID.");
            }

            if (scope.value === "branch" &&
                !/^[A-Z0-9]+(?:-[A-Z0-9]+)*$/.test(value)) {
                throw new Error("Invalid branch code.");
            }

            const why = reason.value.trim();
            if (!why) throw new Error("Permission reason required.");

            const payload = {
                subject_id: subjectId,
                scope: scope.value,
                target: value,
                effect: effect.value,
                origin: origin.value,
                reason: why,
                description: description.value.trim()
            };

            if (expiration.value) {
                const date = new Date(expiration.value);

                if (!Number.isFinite(date.getTime()) ||
                    date.getTime() <= Date.now()) {
                    throw new Error("Invalid expiration.");
                }

                payload.expires_at = date.toISOString();
            }

            if (!window.confirm([
                t("Confirm permission grant?"),
                subjectLabel,
                subjectId,
                payload.effect,
                payload.scope + ": " + payload.target
            ].join("\n"))) return;

            await api("/api/management/permissions/grant", payload);

            reason.value = "";
            description.value = "";
            expiration.value = "";

            await loadHistory();
        }

        async function revoke(item) {
            requireSubject();

            const why = revokeReason.value.trim();

            if (!why) throw new Error("Revocation reason required.");

            if (!Number.isSafeInteger(item.permission_id) ||
                item.permission_id <= 0 ||
                !["individual", "department"].includes(item.origin)) {
                throw new Error("Invalid permission identity.");
            }

            if (!window.confirm([
                t("Confirm permission revocation?"),
                item.origin,
                item.origin === "department"
                    ? t("This affects the department and its members.")
                    : history.subject.username,
                item.origin === "department"
                    ? (history.department?.name || "-")
                    : history.subject.user_id,
                item.effect,
                item.scope + ": " + item.target
            ].join("\n"))) return;

            await api("/api/management/permissions/revoke", {
                permission_id: item.permission_id,
                origin: item.origin,
                reason: why
            });

            await loadHistory();
        }

        function renderHistory() {
            historyHost.replaceChildren();
            if (!history) return;

            const table = el("table", null, "ax-v5-table");
            const head = el("thead");
            const header = el("tr");

            for (const label of [
                "Origin", "Effect", "Scope", "Target",
                "Lifecycle", "Target state", "Reason",
                "Description", "Created", "Expires",
                "Revoked", "Revocation reason", "Action"
            ]) {
                header.append(el("th", t(label)));
            }

            head.append(header);
            table.append(head);

            const body = el("tbody");

            const rules = [
                ...history.individual_permissions,
                ...history.department_permissions
            ];

            for (const item of rules) {
                const row = el("tr");

                for (const value of [
                    item.origin, item.effect, item.scope,
                    item.target, item.lifecycle_status,
                    item.target_state, item.reason,
                    item.description, item.created_at,
                    item.expires_at, item.revoked_at,
                    item.revoke_reason
                ]) {
                    row.append(el("td", value ?? "-"));
                }

                const action = el("td");

                if (item.lifecycle_status !== "REVOKED") {
                    action.append(button("Revoke", () => revoke(item)));
                }

                row.append(action);
                body.append(row);
            }

            table.append(body);
            historyHost.append(table);

            if (!rules.length) {
                historyHost.append(el("p", t("No permission history.")));
            }
        }

        function card(title, ...children) {
            const node = el("section", null, "ax-v5-card");
            node.append(el("h3", t(title)), ...children);
            return node;
        }

        departmentSelect.addEventListener("change", syncDepartment);

        userSelect.addEventListener("change", () => {
            clearHistory();
            execute(loadHistory);
        });

        scope.addEventListener("change", syncScope);

        const departmentCard = card(
            "Departments",
            field("Department", departmentSelect),
            field("Name", departmentName),
            field("Description", departmentDescription),
            button("Create department", createDepartment),
            button("Save department", editDepartment),
            button("Change status", toggleDepartment)
        );

        const membershipCard = card(
            "Department membership",
            field("User", userSelect),
            subjectInfo,
            field("Department", membershipSelect),
            button("Assign or transfer", () => changeMembership(false)),
            button("Remove membership", () => changeMembership(true))
        );

        const permissionCard = card(
            "Permission rules",
            el("p", t("DENY overrides ALLOW.")),
            field("Origin", origin),
            field("Effect", effect),
            field("Scope", scope),
            field("Category", category),
            field("Target", target),
            field("Reason", reason),
            field("Description", description),
            field("Expiration (local time)", expiration),
            button("Grant permission", grant)
        );

        const historyCard = card(
            "Permission history",
            el("p", t("Lifecycle status is not an effective access decision.")),
            field("Revocation reason", revokeReason),
            historyHost
        );

        content.append(
            departmentCard, membershipCard,
            permissionCard, historyCard
        );

        panel.append(
            el("h2", t("Advanced access management")),
            button("Refresh management", refresh),
            notice,
            content
        );

        host.replaceChildren(panel);
        syncScope();
        execute(refresh);

        return Object.freeze({
            refresh: () => execute(refresh),
            destroy: () => {
                disposed = true;
                clearProtected();
                panel.remove();
            }
        });
    }

    window.AeronexAdvancedManagement = Object.freeze({ mount });
})();