
(function () {
    "use strict";

    const contract = {"resources": {"materials": ["part_number", "name", "unit"], "warehouses": ["code", "name"], "components": ["material_id", "serial_number"], "stock_movements": ["material_id", "warehouse_id", "quantity_delta", "reason"], "component_installations": ["component_id", "configuration_id", "event_type"], "personnel": ["employee_number", "user_id", "department_id", "full_name", "job_title"], "leave_types": ["code", "name"], "leave_requests": ["personnel_id", "leave_type_id", "start_date", "end_date", "requested_minutes"], "leave_ledger": ["personnel_id", "leave_type_id", "minutes_delta", "reason"]}, "groups": {"inventory": ["materials", "warehouses", "components", "stock_movements", "component_installations"], "workforce": ["personnel", "leave_types", "leave_requests", "leave_ledger"]}, "fields": ["code", "component_id", "configuration_id", "department_id", "employee_number", "end_date", "event_type", "full_name", "job_title", "leave_type_id", "material_id", "minutes_delta", "name", "part_number", "personnel_id", "quantity_delta", "reason", "requested_minutes", "serial_number", "start_date", "unit", "user_id", "warehouse_id"], "allowed_role": "01", "page_size": 100, "approval_enabled": false, "activation_enabled": false};


    const relations = Object.freeze({"material_id": {"resource": "materials", "labels": ["part_number", "name"]}, "warehouse_id": {"resource": "warehouses", "labels": ["code", "name"]}, "component_id": {"resource": "components", "labels": ["serial_number"]}, "personnel_id": {"resource": "personnel", "labels": ["employee_number", "full_name"]}, "leave_type_id": {"resource": "leave_types", "labels": ["code", "name"]}, "user_id": {"resource": "relation_users", "labels": ["name", "full_name"]}, "department_id": {"resource": "relation_departments", "labels": ["name"]}, "configuration_id": {"resource": "relation_configurations", "labels": ["aircraft_key", "version"]}});

    function mount(host, options = {}) {

        if (!(host instanceof HTMLElement)) {
            throw new TypeError("Operations host required");
        }

        if (options.role !== contract.allowed_role) {
            host.replaceChildren();
            return {dispose() { host.replaceChildren(); }};
        }

        const translate = typeof options.translate === "function"
            ? options.translate : value => value;

        const t = value => String(translate(value));
        const group = options.group === "workforce"
            ? "workforce" : "inventory";

        let approvalController = null;
        let approvalActive = false;
        let disposed = false;
        let generation = 0;
        let controller = null;
        let busy = false;
        let rows = [];

        let offset = 0;
        let relationGeneration = 0;
        let relationController = null;
        let relationPending = false;
        let relationFailed = false;


        function el(tag, value, cls) {
            const node = document.createElement(tag);
            if (value !== undefined && value !== null) {
                node.textContent = String(value);
            }
            if (cls) node.className = cls;
            return node;
        }

        function button(label, action) {
            const node = el("button", t(label));
            node.type = "button";
            node.addEventListener("click", action);
            return node;
        }

        const panel = el("section", null, "ax-operations ax-management");
        const heading = el("h2", t(
            group === "inventory"
                ? "Material and component management"
                : "Personnel and leave management"
        ));

        const tabs = el("nav", null, "ax-operations-tabs");
        const toolbar = el("div", null, "ax-management-toolbar");
        const notice = el("p", "", "ax-management-notice");
        notice.setAttribute("role", "status");

        const search = el("input");
        search.type = "search";
        search.placeholder = t("Search current page");
        search.setAttribute("aria-label", t("Search current page"));

        const tableWrap = el("div", null, "ax-management-table-wrap");
        const table = el("table");
        tableWrap.append(table);

        const form = el("form", null, "ax-management-form");
        const editor = el("section", null, "ax-management-editor");
        editor.append(el("h3", t("Create record")), form);

        let resource = contract.groups[group][0];

        function show(message, error = false) {
            notice.textContent = t(message);
            notice.dataset.state = error ? "error" : "ready";
        }

        function setBusy(value) {
            busy = value;
            panel.setAttribute("aria-busy", String(value));
            panel.querySelectorAll("button").forEach(node => {
                node.disabled = value;
            });

            updateSubmitState();
        }


        function updateSubmitState() {
            const submit = form.querySelector(
                'button[type="submit"]'
            );

            if (submit) {
                submit.disabled = busy
                    || relationPending
                    || relationFailed;
            }
        }

        function cancelRelations() {
            relationGeneration++;

            if (relationController) {
                relationController.abort();
            }

            relationController = null;
            relationPending = false;
            relationFailed = false;
        }

        async function relationRows(spec, signal) {
            const items = [];
            const identities = new Set();
            const pageSize = 500;
            const maximum = 10000;

            for (let start = 0; start <= maximum; start += pageSize) {
                const response = await fetch(
                    "/api/operations/" + spec.resource
                    + "?limit=" + pageSize
                    + "&offset=" + start,
                    {
                        method: "GET",
                        credentials: "same-origin",
                        cache: "no-store",
                        signal,
                        headers: {
                            "Accept": "application/json"
                        }
                    }
                );

                if (!response.ok) {
                    throw new Error(({
                        401: "Session expired.",
                        403: "Access denied."
                    })[response.status] || "Operation unavailable.");
                }

                const result = await response.json();

                if (!result
                    || !Array.isArray(result.items)
                    || result.items.length > pageSize) {
                    throw new Error("Invalid response.");
                }

                for (const row of result.items) {
                    if (!row
                        || typeof row.id !== "string"
                        || !row.id
                        || identities.has(row.id)) {
                        throw new Error("Invalid response.");
                    }

                    identities.add(row.id);

                    if (identities.size > maximum) {
                        throw new Error("Too many related records.");
                    }

                    if (row.active === 0 || row.active === false) {
                        continue;
                    }

                    items.push(row);
                }

                if (result.items.length < pageSize) {
                    return items;
                }
            }

            throw new Error("Too many related records.");
        }

        async function loadRelations() {
            cancelRelations();

            const fields = Array.from(
                form.querySelectorAll("select[data-relation]")
            );

            if (!fields.length) {
                updateSubmitState();
                return;
            }

            const token = relationGeneration;
            relationController = new AbortController();
            const signal = relationController.signal;

            relationPending = true;
            updateSubmitState();

            try {
                const results = await Promise.all(
                    fields.map(field =>
                        relationRows(
                            relations[field.name],
                            signal
                        )
                    )
                );

                if (disposed || token !== relationGeneration) {
                    return;
                }

                for (let index = 0; index < fields.length; index++) {
                    const field = fields[index];
                    const spec = relations[field.name];

                    field.replaceChildren();

                    const placeholder = el(
                        "option",
                        t("Select related record")
                    );

                    placeholder.value = "";
                    placeholder.disabled = field.name !== "user_id";
                    placeholder.selected = true;
                    field.append(placeholder);

                    const sorted = results[index].map(row => ({
                        id: row.id,
                        label: spec.labels.map(
                            key => String(row[key] ?? "")
                        ).filter(Boolean).join(" - ") || row.id
                    })).sort((a, b) =>
                        a.label.localeCompare(b.label)
                    );

                    for (const item of sorted) {
                        const option = el("option", item.label);
                        option.value = item.id;
                        field.append(option);
                    }

                    const optionalRelation =
                        resource === "personnel"
                        && field.name === "user_id";

                    field.disabled =
                        sorted.length === 0 && !optionalRelation;

                    if (!sorted.length && !optionalRelation) {
                        relationFailed = true;
                    }
                }

                if (relationFailed) {
                    show("No related records.", true);
                }

            } catch (error) {
                if (!disposed && token === relationGeneration) {
                    relationFailed = true;

                    for (const field of fields) {
                        field.replaceChildren();
                        field.disabled = true;
                    }

                    show(error.message, true);
                }
            } finally {
                if (!disposed && token === relationGeneration) {
                    relationPending = false;
                    updateSubmitState();
                }
            }
        }

        function cancelRead() {

            generation++;
            if (controller) controller.abort();
            controller = null;
        }

        async function api(body, signal) {
            const path = "/api/operations/" + resource;
            const response = await fetch(
                body === undefined
                    ? path + "?limit=100&offset=" + offset
                    : path,
                {
                    method: body === undefined ? "GET" : "POST",
                    credentials: "same-origin",
                    cache: "no-store",
                    signal,
                    headers: body === undefined
                        ? {"Accept": "application/json"}
                        : {
                            "Accept": "application/json",
                            "Content-Type": "application/json"
                        },
                    ...(body === undefined
                        ? {} : {body: JSON.stringify(body)})
                }
            );

            if (!response.ok) {
                throw new Error(({
                    401: "Session expired.",
                    403: "Access denied.",
                    409: "Operation conflicts with current state.",
                    422: "Check supplied values."
                })[response.status] || "Operation unavailable.");
            }

            return response.json();
        }

        function renderRows() {
            table.replaceChildren();

            const columns = ["id", ...contract.resources[resource]];

            const head = el("thead");
            const header = el("tr");

            for (const key of columns) {
                header.append(el("th", t(key)));
            }

            head.append(header);
            table.append(head);

            const body = el("tbody");
            const query = search.value.trim().toLocaleLowerCase();

            const visible = rows.filter(row =>
                columns.some(key =>
                    String(row[key] ?? "")
                        .toLocaleLowerCase().includes(query)
                )
            );

            for (const row of visible) {
                const tr = el("tr");

                for (const key of columns) {
                    tr.append(el("td", row[key] ?? ""));
                }

                body.append(tr);
            }

            if (!visible.length) {
                const tr = el("tr");
                const td = el("td", t("No records."));
                td.colSpan = columns.length;
                tr.append(td);
                body.append(tr);
            }

            table.append(body);
        }

        async function load() {
            if (disposed || busy) return;

            cancelRead();
            const token = generation;
            controller = new AbortController();

            rows = [];
            renderRows();
            setBusy(true);
            show("Loading...");

            try {
                const result = await api(
                    undefined, controller.signal
                );

                if (disposed || token !== generation) return;

                if (!result || !Array.isArray(result.items)
                    || result.items.length > 100
                    || result.items.some(row =>
                        !row || typeof row.id !== "string"
                    )) {
                    throw new Error("Invalid response.");
                }

                rows = result.items;
                renderRows();
                show("Ready.");

            } catch (error) {
                if (!disposed && token === generation) {
                    rows = [];
                    renderRows();
                    show(error.message, true);
                }
            } finally {
                if (!disposed && token === generation) {
                    setBusy(false);
                }
            }
        }

        const integerFields = {
            quantity_delta: [-1000000000, 1000000000],
            requested_minutes: [1, 525600],
            minutes_delta: [1, 525600]
        };

        const lengths = {
            part_number: 128,
            name: 256,
            unit: 32,
            code: 64,
            serial_number: 128,
            employee_number: 64,
            full_name: 256,
            job_title: 256,
            reason: 1000
        };

        function renderForm() {
            cancelRelations();
            form.replaceChildren();

            for (const key of contract.resources[resource]) {
                const label = el("label", null, "ax-management-field");
                label.append(el("span", t(key)));

                const input = el(
                    key === "event_type" || relations[key]
                        ? "select" : "input"
                );

                input.name = key;
                input.required = !["user_id", "job_title"].includes(key);

                if (relations[key]) {
                    input.dataset.relation = relations[key].resource;
                    input.disabled = true;

                    const placeholder = el(
                        "option",
                        t("Loading...")
                    );

                    placeholder.value = "";
                    input.append(placeholder);

                } else if (key === "event_type") {
                    for (const value of ["INSTALL", "REMOVE"]) {
                        const option = el("option", t(value));
                        option.value = value;
                        input.append(option);
                    }
                } else if (integerFields[key]) {
                    input.type = "number";
                    input.step = "1";
                    input.min = integerFields[key][0];
                    input.max = integerFields[key][1];
                } else if (["start_date", "end_date"].includes(key)) {
                    input.type = "date";
                } else {
                    input.type = "text";
                    input.maxLength = key === "name"
                        && resource === "leave_types"
                        ? 128 : lengths[key] || 128;
                }

                label.append(input);
                form.append(label);
            }

            const save = el("button", t("Save"));
            save.type = "submit";
            form.append(save);
            updateSubmitState();
        }

        form.addEventListener("submit", async event => {
            event.preventDefault();

            if (disposed || busy || relationPending
                || relationFailed || !form.reportValidity()) return;

            const payload = resource === "personnel"
                ? {user_id: null} : {};

            for (const [key, value] of new FormData(form)) {
                payload[key] = integerFields[key]
                    ? Number(value)
                    : key === "user_id" && !value.trim()
                        ? null : value.trim();
            }

            if (payload.quantity_delta === 0
                || Object.keys(integerFields).some(key =>
                    key in payload && !Number.isSafeInteger(payload[key])
                )) {
                show("Check supplied values.", true);
                return;
            }

            setBusy(true);

            try {
                const result = await api(payload);

                if (disposed) return;

                if (!result || typeof result.id !== "string") {
                    throw new Error("Invalid response.");
                }

                form.reset();
                setBusy(false);
                offset = 0;
                await load();

            } catch (error) {
                if (!disposed) show(error.message, true);
            } finally {
                if (!disposed) setBusy(false);
            }
        });

        function selectResource(value) {
            if (disposed || busy) return;

            if (approvalController) {
                approvalController.dispose();
                approvalController = null;
            }

            approvalActive = false;
            approvalHost.hidden = true;
            toolbar.hidden = false;
            notice.hidden = false;
            tableWrap.hidden = false;
            editor.hidden = false;

            resource = value;
            offset = 0;
            rows = [];
            search.value = "";

            tabs.querySelectorAll("button").forEach(node => {
                node.setAttribute(
                    "aria-current",
                    node.dataset.resource === resource
                        ? "page" : "false"
                );
            });

            renderForm();
            renderRows();

            load().then(() => {
                if (!disposed) loadRelations();
            });
        }

        const approvalHost = el("div");
        approvalHost.hidden = true;

        function selectApproval() {
            if (disposed || busy || approvalActive) return;

            cancelRead();
            cancelRelations();

            approvalActive = true;
            rows = [];
            form.reset();
            renderRows();

            toolbar.hidden = true;
            notice.hidden = true;
            tableWrap.hidden = true;
            editor.hidden = true;

            tabs.querySelectorAll("button").forEach(node => {
                node.setAttribute("aria-current",
                    node.dataset.resource === "approval_requests"
                        ? "page" : "false");
            });

            approvalHost.hidden = false;

            approvalController = AXApproval.mount(approvalHost, {
                role: options.role
            });
        }

        for (const value of contract.groups[group]) {
            const tab = button(value, () => selectResource(value));
            tab.dataset.resource = value;
            tabs.append(tab);
        }

        if (group === "workforce") {
            const approvalTab = button("approvals", selectApproval);
            approvalTab.textContent = AXApproval.translate("approvals");
            approvalTab.dataset.resource = "approval_requests";
            tabs.append(approvalTab);
        }

        toolbar.append(
            search,
            button("Refresh", async () => {
                await load();
                if (!disposed) await loadRelations();
            }),
            button("Previous", () => {
                if (!busy && offset >= 100) {
                    offset -= 100;
                    load();
                }
            }),
            button("Next", () => {
                if (!busy && rows.length === 100 && offset < 1000000) {
                    offset += 100;
                    load();
                }
            })
        );

        search.addEventListener("input", renderRows);

        panel.append(
            heading, tabs, toolbar, notice, tableWrap, editor, approvalHost
        );

        host.replaceChildren(panel);
        selectResource(resource);

        return {
            dispose() {
                disposed = true;

                if (approvalController) {
                    approvalController.dispose();
                    approvalController = null;
                }

                cancelRead();
                cancelRelations();
                rows = [];
                form.reset();
                host.replaceChildren();
            }
        };
    }

    window.AXOperations = Object.freeze({mount});
})();
