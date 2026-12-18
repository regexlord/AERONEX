(function () {
    "use strict";

    const roles = Object.freeze({
        "01": "Admin",
        "02": "Viewer",
        "03": "Limited"
    });

    function element(tag, text, className) {
        const node = document.createElement(tag);

        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }

        if (className) {
            node.className = className;
        }

        return node;
    }

    async function request(path, method = "GET", body) {
        const options = {
            method,
            credentials: "same-origin",
            cache: "no-store",
            headers: {
                "Accept": "application/json"
            }
        };

        if (body !== undefined) {
            options.headers["Content-Type"] =
                "application/json";

            options.body = JSON.stringify(body);
        }

        const response = await fetch(path, options);

        if (!response.ok) {
            const messages = {
                400: "Invalid request.",
                401: "Session expired. Sign in again.",
                403: "Access denied.",
                404: "Resource not found.",
                409: "Operation conflicts with current state.",
                422: "Check the supplied values.",
                429: "Too many requests."
            };

            const error = new Error(
                messages[response.status] ||
                "Operation unavailable."
            );

            error.status = response.status;
            throw error;
        }

        return response.json();
    }

    function mount(host, options = {}) {
        if (!(host instanceof HTMLElement)) {
            throw new TypeError("Management host required");
        }

        const translate =
            typeof options.translate === "function"
                ? options.translate
                : value => value;

        const t = value => String(translate(value));

        let disposed = false;
        let busy = false;
        let actor = null;
        let users = [];
        let generation = 0;

        const panel = element(
            "section", null, "ax-management"
        );

        const header = element(
            "div", null, "ax-management-header"
        );

        const title = element(
            "h2", t("User Management")
        );

        const subtitle = element(
            "p", t("Accounts, roles and access permissions")
        );

        const heading = element("div");
        heading.append(title, subtitle);

        const notice = element(
            "div", "", "ax-management-notice"
        );

        notice.setAttribute("role", "status");
        notice.setAttribute("aria-live", "polite");

        const stats = element(
            "div", null, "ax-management-stats"
        );

        const toolbar = element(
            "div", null, "ax-management-toolbar"
        );

        const search = element("input");
        search.type = "search";
        search.placeholder = t("Search users");
        search.setAttribute("aria-label", t("Search users"));

        const roleFilter = element("select");

        roleFilter.setAttribute(
            "aria-label", t("Filter by role")
        );

        const all = element("option", t("All roles"));
        all.value = "";
        roleFilter.append(all);

        for (const [value, label] of Object.entries(roles)) {
            const option = element("option", t(label));
            option.value = value;
            roleFilter.append(option);
        }

        const tableHost = element(
            "div", null, "ax-management-table-wrap"
        );

        const editor = element(
            "div", null, "ax-management-editor"
        );

        editor.hidden = true;

        const permissions = element(
            "div", null, "ax-management-permissions"
        );

        permissions.hidden = true;

        function notify(message, failed = false) {
            if (disposed) return;

            notice.textContent = t(message);
            notice.dataset.state =
                failed ? "error" : "success";
        }

        function clearSensitive() {
            for (const input of panel.querySelectorAll(
                'input[type="password"]'
            )) {
                input.value = "";
            }
        }

        function clearProtected() {
            generation += 1;
            actor = null;
            users = [];

            clearSensitive();

            stats.replaceChildren();
            tableHost.replaceChildren();
            editor.replaceChildren();
            permissions.replaceChildren();

            editor.hidden = true;
            permissions.hidden = true;
            toolbar.hidden = true;
            header.hidden = true;
        }

        function button(label, handler, secondary = false) {
            const node = element(
                "button",
                t(label),
                secondary
                    ? "ax-management-secondary"
                    : "ax-management-button"
            );

            node.type = "button";

            node.addEventListener("click", handler);

            return node;
        }

        async function execute(operation) {
            if (disposed || busy) return;

            busy = true;
            panel.setAttribute("aria-busy", "true");

            const controls = Array.from(
                panel.querySelectorAll(
                    "button,input,select"
                )
            ).map(node => [node, node.disabled]);

            for (const [node] of controls) {
                node.disabled = true;
            }

            try {
                await operation();
            } catch (error) {
                if (error.status === 401 ||
                    error.status === 403) {
                    clearProtected();
                }

                notify(
                    error instanceof Error
                        ? error.message
                        : "Operation unavailable.",
                    true
                );
            } finally {
                clearSensitive();

                for (const [node, disabled] of controls) {
                    node.disabled = disabled;
                }

                busy = false;
                panel.removeAttribute("aria-busy");
            }
        }

        function renderStats() {
            stats.replaceChildren();

            const values = [
                ["Total users", users.length],
                [
                    "Active",
                    users.filter(user => Boolean(user.active)).length
                ],
                [
                    "Inactive",
                    users.filter(user => !user.active).length
                ],
                [
                    "Limited",
                    users.filter(user => user.role === "03").length
                ]
            ];

            for (const [label, value] of values) {
                const card = element(
                    "div", null, "ax-management-stat"
                );

                card.append(
                    element("small", t(label)),
                    element("strong", value)
                );

                stats.append(card);
            }
        }

        function field(form, label, name, value = "",
                       type = "text", required = false) {
            const wrapper = element(
                "label", null, "ax-management-field"
            );

            const input = element("input");

            input.name = name;
            input.type = type;
            input.value = value;
            input.required = required;

            if (type === "password") {
                input.autocomplete = "new-password";
            }

            wrapper.append(
                element("span", t(label)),
                input
            );

            form.append(wrapper);

            return input;
        }

        function closeEditor() {
            clearSensitive();
            editor.replaceChildren();
            editor.hidden = true;
        }

        function openEditor(mode, user = null) {
            if (busy || disposed || !actor) return;

            closeEditor();

            editor.hidden = false;

            const labels = {
                create: "Create user",
                edit: "Edit user",
                activate: "Activate account",
                reset: "Reset password"
            };

            const form = element(
                "form", null, "ax-management-form"
            );

            editor.append(
                element("h3", t(labels[mode])),
                form
            );

            let name;
            let password;
            let role;
            let fullName;
            let department;

            if (mode === "create" || mode === "edit") {
                name = field(
                    form, "Username", "name",
                    user ? user.name : "", "text", true
                );

                fullName = field(
                    form, "Full name", "full_name",
                    user ? user.full_name || "" : ""
                );

                department = field(
                    form, "Department", "department",
                    user ? user.department || "" : ""
                );
            } else {
                form.append(element("p", user.name));
            }

            if (mode === "create") {
                const wrapper = element(
                    "label", null, "ax-management-field"
                );

                role = element("select");
                role.name = "role";

                for (const value of ["02", "03", "01"]) {
                    const option = element(
                        "option", t(roles[value])
                    );

                    option.value = value;
                    role.append(option);
                }

                wrapper.append(
                    element("span", t("Role")),
                    role
                );

                form.append(wrapper);
            }

            if (mode !== "edit") {
                password = field(
                    form, "New password", "password",
                    "", "password", true
                );
            }

            const actions = element(
                "div", null, "ax-management-actions"
            );

            const save = element(
                "button", t("Save"),
                "ax-management-button"
            );

            save.type = "submit";

            actions.append(
                save,
                button("Cancel", closeEditor, true)
            );

            form.append(actions);

            form.addEventListener("submit", event => {
                event.preventDefault();

                execute(async () => {
                    if (mode === "create") {
                        await request(
                            "/api/users", "POST", {
                                name: name.value,
                                password: password.value,
                                role: role.value,
                                full_name: fullName.value,
                                department: department.value
                            }
                        );
                    }

                    if (mode === "edit") {
                        await request(
                            "/api/users/edit", "POST", {
                                old_name: user.name,
                                new_name: name.value,
                                full_name: fullName.value,
                                department: department.value
                            }
                        );
                    }

                    if (mode === "activate") {
                        await request(
                            "/api/users/activate", "POST", {
                                name: user.name,
                                role: user.role,
                                password: password.value
                            }
                        );
                    }

                    if (mode === "reset") {
                        await request(
                            "/api/users/reset-password",
                            "POST", {
                                name: user.name,
                                password: password.value
                            }
                        );
                    }

                    closeEditor();
                    await refresh();
                    notify("Operation completed.");
                });
            });
        }

        async function loadPermissions(user) {
            if (user.role !== "03") {
                throw new Error("Limited user required.");
            }

            const current = ++generation;

            const rows = await request(
                "/api/permissions/" +
                encodeURIComponent(user.name)
            );

            if (disposed || current !== generation) {
                return;
            }

            if (!Array.isArray(rows)) {
                throw new Error("Invalid permission response.");
            }

            permissions.replaceChildren();
            permissions.hidden = false;

            const bar = element(
                "div", null, "ax-management-toolbar"
            );

            bar.append(
                element(
                    "h3",
                    t("Permissions") + " - " + user.name
                ),
                button("Close", () => {
                    generation += 1;
                    permissions.replaceChildren();
                    permissions.hidden = true;
                }, true)
            );

            permissions.append(bar);

            const list = element("div");

            for (const permission of rows) {
                const row = element(
                    "div", null, "ax-management-permission-row"
                );

                row.append(
                    element("span", permission.scope),
                    element("strong", permission.target),
                    button("Revoke", () => {
                        if (!window.confirm(
                            t("Revoke this permission?")
                        )) return;

                        execute(async () => {
                            await request(
                                "/api/permissions/" +
                                encodeURIComponent(
                                    String(permission.id)
                                ),
                                "DELETE"
                            );

                            await loadPermissions(user);
                            notify("Permission revoked.");
                        });
                    }, true)
                );

                list.append(row);
            }

            if (!rows.length) {
                list.append(
                    element("p", t("No assigned permissions."))
                );
            }

            permissions.append(list);

            const form = element(
                "form", null, "ax-management-form"
            );

            const wrapper = element(
                "label", null, "ax-management-field"
            );

            const scope = element("select");

            for (const value of [
                "category", "branch", "record"
            ]) {
                const option = element("option", t(value));
                option.value = value;
                scope.append(option);
            }

            wrapper.append(
                element("span", t("Scope")), scope
            );

            form.append(wrapper);

            const target = field(
                form, "Target", "target", "", "text", true
            );

            const grant = element(
                "button", t("Grant permission"),
                "ax-management-button"
            );

            grant.type = "submit";
            form.append(grant);

            form.addEventListener("submit", event => {
                event.preventDefault();

                execute(async () => {
                    await request(
                        "/api/permissions/grant", "POST", {
                            username: user.name,
                            scope: scope.value,
                            target: target.value
                        }
                    );

                    await loadPermissions(user);
                    notify("Permission granted.");
                });
            });

            permissions.append(form);
        }

        function renderUsers() {
            if (disposed || !actor) return;

            tableHost.replaceChildren();

            const term = search.value.trim().toLowerCase();

            const filtered = users.filter(user => {
                const matchesRole =
                    !roleFilter.value ||
                    user.role === roleFilter.value;

                const searchable = [
                    user.name,
                    user.full_name,
                    user.department
                ].map(value => String(value || ""))
                 .join(" ").toLowerCase();

                return matchesRole &&
                    searchable.includes(term);
            });

            const table = element("table");
            const head = element("thead");
            const headings = element("tr");

            for (const label of [
                "Username", "Full name", "Department",
                "Role", "Status", "Actions"
            ]) {
                const th = element("th", t(label));
                th.scope = "col";
                headings.append(th);
            }

            head.append(headings);
            table.append(head);

            const body = element("tbody");

            for (const user of filtered) {
                const row = element("tr");

                for (const value of [
                    user.name,
                    user.full_name || "-",
                    user.department || "-",
                    t(roles[user.role] || "Unknown")
                ]) {
                    row.append(element("td", value));
                }

                const status = element("td");

                const pill = element(
                    "span",
                    t(user.active ? "Active" : "Inactive"),
                    "ax-management-status"
                );

                pill.dataset.active =
                    user.active ? "true" : "false";

                status.append(pill);
                row.append(status);

                const actions = element("td");
                const group = element(
                    "div", null, "ax-management-actions"
                );

                group.append(
                    button("Edit", () => {
                        openEditor("edit", user);
                    }, true)
                );

                if (user.active) {
                    group.append(
                        button("Reset password", () => {
                            openEditor("reset", user);
                        }, true)
                    );

                    if (user.name !== actor.name) {
                        group.append(
                            button("Deactivate", () => {
                                if (!window.confirm(
                                    t("Deactivate this account?")
                                )) return;

                                execute(async () => {
                                    await request(
                                        "/api/users/deactivate",
                                        "POST",
                                        {name: user.name}
                                    );

                                    await refresh();
                                    notify("Account deactivated.");
                                });
                            }, true)
                        );
                    }
                } else {
                    group.append(
                        button("Activate", () => {
                            openEditor("activate", user);
                        }, true)
                    );
                }

                if (user.role === "03") {
                    group.append(
                        button("Permissions", () => {
                            execute(
                                () => loadPermissions(user)
                            );
                        }, true)
                    );
                }

                actions.append(group);
                row.append(actions);
                body.append(row);
            }

            if (!filtered.length) {
                const row = element("tr");
                const cell = element(
                    "td", t("No matching users.")
                );

                cell.colSpan = 6;
                row.append(cell);
                body.append(row);
            }

            table.append(body);
            tableHost.append(table);
        }

        async function refresh() {
            const identity = await request("/api/me");

            if (disposed) return;

            if (!identity || identity.role !== "01") {
                clearProtected();

                const error = new Error("Access denied.");
                error.status = 403;
                throw error;
            }

            const result = await request("/api/users");

            if (disposed) return;

            if (!Array.isArray(result)) {
                throw new Error("Invalid user response.");
            }

            actor = identity;
            users = result;

            generation += 1;
            permissions.replaceChildren();
            permissions.hidden = true;

            header.hidden = false;
            toolbar.hidden = false;

            renderStats();
            renderUsers();
        }

        header.append(
            heading,
            button("Create user", () => {
                openEditor("create");
            })
        );

        toolbar.append(
            search,
            roleFilter,
            button("Refresh", () => execute(refresh), true)
        );

        search.addEventListener("input", renderUsers);
        roleFilter.addEventListener("change", renderUsers);

        header.hidden = true;
        toolbar.hidden = true;

        panel.append(
            header, notice, stats, toolbar,
            editor, tableHost, permissions
        );

        host.replaceChildren(panel);

        execute(refresh);

        return Object.freeze({
            refresh: () => execute(refresh),

            destroy: () => {
                disposed = true;
                generation += 1;
                clearSensitive();
                users = [];
                actor = null;
                panel.remove();
            }
        });
    }

    window.AeronexManagement = Object.freeze({
        mount
    });
})();
