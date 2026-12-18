
(function () {
    "use strict";

    const dictionary = {"en": {"approvals": "Approvals", "submit": "Submit for approval", "leave_id": "Leave request ID", "state": "State", "PENDING": "Pending", "APPROVED": "Approved", "REJECTED": "Rejected", "CANCELLED": "Cancelled", "approve": "Approve", "reject": "Reject", "cancel": "Cancel request", "reason": "Reason", "decision": "Record decision", "confirm": "Confirm this operation?", "grant_locked": "Grant management is disabled.", "requester": "Requester", "created": "Created", "saved": "Operation recorded.", "unknown_result": "Result uncertain. Refresh before retrying."}, "tr": {"approvals": "Onay y\u00f6netimi", "submit": "Onaya g\u00f6nder", "leave_id": "\u0130zin talebi kimli\u011fi", "state": "Durum", "PENDING": "Bekliyor", "APPROVED": "Onayland\u0131", "REJECTED": "Reddedildi", "CANCELLED": "\u0130ptal edildi", "approve": "Onayla", "reject": "Reddet", "cancel": "Talebi iptal et", "reason": "Gerek\u00e7e", "decision": "Karar\u0131 kaydet", "confirm": "Bu i\u015flemi onayl\u0131yor musunuz?", "grant_locked": "Yetki tan\u0131mlama y\u00f6netimi kapal\u0131d\u0131r.", "requester": "Talep sahibi", "created": "Olu\u015fturulma", "saved": "\u0130\u015flem kaydedildi.", "unknown_result": "Sonu\u00e7 belirsiz. Tekrar denemeden \u00f6nce yenileyin."}, "az": {"approvals": "T\u0259sdiql\u0259r", "submit": "T\u0259sdiq\u0259 g\u00f6nd\u0259r", "leave_id": "M\u0259zuniyy\u0259t sor\u011fusu ID", "state": "V\u0259ziyy\u0259t", "PENDING": "G\u00f6zl\u0259yir", "APPROVED": "T\u0259sdiql\u0259nib", "REJECTED": "R\u0259dd edilib", "CANCELLED": "L\u0259\u011fv edilib", "approve": "T\u0259sdiql\u0259", "reject": "R\u0259dd et", "cancel": "Sor\u011funu l\u0259\u011fv et", "reason": "S\u0259b\u0259b", "decision": "Q\u0259rar\u0131 saxla", "confirm": "\u018fm\u0259liyyat\u0131 t\u0259sdiql\u0259yirsiniz?", "grant_locked": "S\u0259lahiyy\u0259t idar\u0259etm\u0259si ba\u011fl\u0131d\u0131r.", "requester": "Sor\u011fu sahibi", "created": "Yarad\u0131lma", "saved": "\u018fm\u0259liyyat saxlan\u0131ld\u0131.", "unknown_result": "N\u0259tic\u0259 qeyri-m\u00fc\u0259yy\u0259ndir. Yenid\u0259n c\u0259hdd\u0259n \u0259vv\u0259l yenil\u0259yin."}, "de": {"approvals": "Genehmigungen", "submit": "Zur Genehmigung senden", "leave_id": "Urlaubsantrag-ID", "state": "Status", "PENDING": "Ausstehend", "APPROVED": "Genehmigt", "REJECTED": "Abgelehnt", "CANCELLED": "Storniert", "approve": "Genehmigen", "reject": "Ablehnen", "cancel": "Antrag stornieren", "reason": "Begr\u00fcndung", "decision": "Entscheidung speichern", "confirm": "Vorgang best\u00e4tigen?", "grant_locked": "Berechtigungsvergabe ist deaktiviert.", "requester": "Antragsteller", "created": "Erstellt", "saved": "Vorgang gespeichert.", "unknown_result": "Ergebnis unklar. Vor erneutem Versuch aktualisieren."}, "fr": {"approvals": "Approbations", "submit": "Soumettre pour approbation", "leave_id": "ID de demande de cong\u00e9", "state": "\u00c9tat", "PENDING": "En attente", "APPROVED": "Approuv\u00e9", "REJECTED": "Refus\u00e9", "CANCELLED": "Annul\u00e9", "approve": "Approuver", "reject": "Refuser", "cancel": "Annuler la demande", "reason": "Motif", "decision": "Enregistrer la d\u00e9cision", "confirm": "Confirmer cette op\u00e9ration ?", "grant_locked": "La gestion des autorisations est d\u00e9sactiv\u00e9e.", "requester": "Demandeur", "created": "Cr\u00e9ation", "saved": "Op\u00e9ration enregistr\u00e9e.", "unknown_result": "R\u00e9sultat incertain. Actualiser avant de r\u00e9essayer."}, "hr": {"approvals": "Odobrenja", "submit": "Po\u0161alji na odobrenje", "leave_id": "ID zahtjeva za dopust", "state": "Status", "PENDING": "Na \u010dekanju", "APPROVED": "Odobreno", "REJECTED": "Odbijeno", "CANCELLED": "Otkazano", "approve": "Odobri", "reject": "Odbij", "cancel": "Otka\u017ei zahtjev", "reason": "Razlog", "decision": "Spremi odluku", "confirm": "Potvrditi ovu radnju?", "grant_locked": "Upravljanje ovlastima je onemogu\u0107eno.", "requester": "Podnositelj", "created": "Izra\u0111eno", "saved": "Radnja je spremljena.", "unknown_result": "Ishod nije siguran. Osvje\u017eite prije ponovnog poku\u0161aja."}, "pl": {"approvals": "Zatwierdzenia", "submit": "Prze\u015blij do zatwierdzenia", "leave_id": "ID wniosku urlopowego", "state": "Stan", "PENDING": "Oczekuje", "APPROVED": "Zatwierdzono", "REJECTED": "Odrzucono", "CANCELLED": "Anulowano", "approve": "Zatwierd\u017a", "reject": "Odrzu\u0107", "cancel": "Anuluj wniosek", "reason": "Uzasadnienie", "decision": "Zapisz decyzj\u0119", "confirm": "Potwierdzi\u0107 operacj\u0119?", "grant_locked": "Zarz\u0105dzanie uprawnieniami jest wy\u0142\u0105czone.", "requester": "Wnioskodawca", "created": "Utworzono", "saved": "Operacja zapisana.", "unknown_result": "Wynik niepewny. Od\u015bwie\u017c przed ponown\u0105 pr\u00f3b\u0105."}, "ru": {"approvals": "\u0421\u043e\u0433\u043b\u0430\u0441\u043e\u0432\u0430\u043d\u0438\u044f", "submit": "\u041e\u0442\u043f\u0440\u0430\u0432\u0438\u0442\u044c \u043d\u0430 \u0441\u043e\u0433\u043b\u0430\u0441\u043e\u0432\u0430\u043d\u0438\u0435", "leave_id": "ID \u0437\u0430\u044f\u0432\u043a\u0438 \u043d\u0430 \u043e\u0442\u043f\u0443\u0441\u043a", "state": "\u0421\u0442\u0430\u0442\u0443\u0441", "PENDING": "\u041e\u0436\u0438\u0434\u0430\u0435\u0442", "APPROVED": "\u041e\u0434\u043e\u0431\u0440\u0435\u043d\u043e", "REJECTED": "\u041e\u0442\u043a\u043b\u043e\u043d\u0435\u043d\u043e", "CANCELLED": "\u041e\u0442\u043c\u0435\u043d\u0435\u043d\u043e", "approve": "\u041e\u0434\u043e\u0431\u0440\u0438\u0442\u044c", "reject": "\u041e\u0442\u043a\u043b\u043e\u043d\u0438\u0442\u044c", "cancel": "\u041e\u0442\u043c\u0435\u043d\u0438\u0442\u044c \u0437\u0430\u044f\u0432\u043a\u0443", "reason": "\u041f\u0440\u0438\u0447\u0438\u043d\u0430", "decision": "\u0421\u043e\u0445\u0440\u0430\u043d\u0438\u0442\u044c \u0440\u0435\u0448\u0435\u043d\u0438\u0435", "confirm": "\u041f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438\u0442\u044c \u043e\u043f\u0435\u0440\u0430\u0446\u0438\u044e?", "grant_locked": "\u0423\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u0435 \u043f\u043e\u043b\u043d\u043e\u043c\u043e\u0447\u0438\u044f\u043c\u0438 \u043e\u0442\u043a\u043b\u044e\u0447\u0435\u043d\u043e.", "requester": "\u0417\u0430\u044f\u0432\u0438\u0442\u0435\u043b\u044c", "created": "\u0421\u043e\u0437\u0434\u0430\u043d\u043e", "saved": "\u041e\u043f\u0435\u0440\u0430\u0446\u0438\u044f \u0437\u0430\u043f\u0438\u0441\u0430\u043d\u0430.", "unknown_result": "\u0420\u0435\u0437\u0443\u043b\u044c\u0442\u0430\u0442 \u043d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u0435\u043d. \u041e\u0431\u043d\u043e\u0432\u0438\u0442\u0435 \u043f\u0435\u0440\u0435\u0434 \u043f\u043e\u0432\u0442\u043e\u0440\u043d\u043e\u0439 \u043f\u043e\u043f\u044b\u0442\u043a\u043e\u0439."}};

    const states = Object.freeze([
        "PENDING", "APPROVED", "REJECTED", "CANCELLED"
    ]);

    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    const hex = /^[0-9a-f]{32}$/;

    function translate(key) {
        const lang = document.getElementById("language");
        const table = dictionary[lang ? lang.value : "en"]
            || dictionary.en;

        return Object.prototype.hasOwnProperty.call(table, key)
            ? table[key]
            : AXOperationsI18n.translate(key);
    }

    function mount(host, options = {}) {
        if (!(host instanceof HTMLElement)) {
            throw new TypeError("Approval host required");
        }

        if (options.role !== "01") {
            host.replaceChildren();
            return {dispose() { host.replaceChildren(); }};
        }

        let disposed = false;
        let busy = false;
        let locked = false;
        let uncertain = false;
        let controller = null;
        let rows = [];
        let offset = 0;

        function el(tag, text, cls) {
            const node = document.createElement(tag);
            if (text !== undefined) node.textContent = String(text);
            if (cls) node.className = cls;
            return node;
        }

        function button(key, action) {
            const node = el("button", translate(key));
            node.type = "button";
            node.addEventListener("click", action);
            return node;
        }

        const panel = el("section", undefined, "ax-approval");
        const notice = el("p", "", "ax-management-notice");
        notice.setAttribute("role", "status");
        notice.setAttribute("aria-live", "polite");

        const toolbar = el("div", undefined, "ax-management-toolbar");
        const wrap = el("div", undefined, "ax-management-table-wrap");
        const table = el("table");
        wrap.append(table);

        const form = el("form", undefined, "ax-management-form");
        const label = el("label", undefined, "ax-management-field");
        const input = el("input");

        input.type = "text";
        input.required = true;
        input.maxLength = 36;
        input.autocomplete = "off";

        label.append(el("span", translate("leave_id")), input);

        const submit = el("button", translate("submit"));
        submit.type = "submit";
        form.append(label, submit);

        const editor = el("form", undefined, "ax-management-form");
        const selected = el("select");
        selected.required = true;

        const action = el("select");
        action.required = true;

        const reason = el("input");
        reason.type = "text";
        reason.required = true;
        reason.maxLength = 1000;
        reason.autocomplete = "off";

        function field(key, control) {
            const node = el("label", undefined, "ax-management-field");
            node.append(el("span", translate(key)), control);
            return node;
        }

        for (const [value, key] of [
            ["APPROVED", "approve"],
            ["REJECTED", "reject"],
            ["CANCELLED", "cancel"]
        ]) {
            const option = el("option", translate(key));
            option.value = value;
            action.append(option);
        }

        const decide = el("button", translate("decision"));
        decide.type = "submit";

        editor.append(
            field("approvals", selected),
            field("decision", action),
            field("reason", reason),
            decide
        );

        function show(key, error = false) {
            notice.textContent = translate(key);
            notice.dataset.state = error ? "error" : "ready";
        }

        function updateControls() {
            panel.setAttribute("aria-busy", String(busy));

            panel.querySelectorAll("button,input,select").forEach(node => {
                node.disabled = busy || locked;
            });

            submit.disabled = busy || locked || uncertain;
            decide.disabled = busy || locked || uncertain || !selected.value;
            previous.disabled = busy || locked || offset === 0;
            next.disabled = busy || locked
                || rows.length !== 100 || offset >= 1000000;
        }

        function render() {
            table.replaceChildren();
            selected.replaceChildren();

            const placeholder = el("option", translate("Select related record"));
            placeholder.value = "";
            selected.append(placeholder);

            const head = el("thead");
            const header = el("tr");

            for (const key of [
                "id", "leave_id", "personnel_id", "requester",
                "department_id", "created", "state"
            ]) {
                header.append(el("th", translate(key)));
            }

            head.append(header);
            table.append(head);

            const body = el("tbody");

            for (const row of rows) {
                const tr = el("tr");

                for (const key of [
                    "id", "leave_request_id", "personnel_id",
                    "requester_id", "department_id", "created_at"
                ]) {
                    tr.append(el("td", row[key]));
                }

                tr.append(el("td", translate(row.state)));
                body.append(tr);

                if (row.state === "PENDING") {
                    const option = el("option", row.id);
                    option.value = row.id;
                    selected.append(option);
                }
            }

            if (!rows.length) {
                const tr = el("tr");
                const cell = el("td", translate("No records."));
                cell.colSpan = 7;
                tr.append(cell);
                body.append(tr);
            }

            table.append(body);
            updateControls();
        }

        async function api(path, payload, signal) {
            const init = {
                method: payload === undefined ? "GET" : "POST",
                credentials: "same-origin",
                cache: "no-store",
                redirect: "error",
                signal,
                headers: {"Accept": "application/json"}
            };

            if (payload !== undefined) {
                init.headers["Content-Type"] = "application/json";
                init.body = JSON.stringify(payload);
            }

            const response = await fetch("/api/operations/" + path, init);

            if (!response.ok) {
                const error = new Error(({
                    401: "Session expired.",
                    403: "Access denied.",
                    409: "Operation conflicts with current state.",
                    400: "Check supplied values.",
                    422: "Check supplied values."
                })[response.status] || "Operation unavailable.");

                error.status = response.status;
                throw error;
            }

            if (response.status !== (payload === undefined ? 200 : 201)) {
                throw new Error("Invalid response.");
            }

            return response.json();
        }

        function validRow(row) {
            return row && uuid.test(row.id)
                && (uuid.test(row.leave_request_id) || hex.test(row.leave_request_id))
                && typeof row.personnel_id === "string"
                && typeof row.requester_id === "string"
                && typeof row.department_id === "string"
                && typeof row.created_at === "string"
                && states.includes(row.state);
        }

        function handleError(error, mutation) {
            if (disposed) return;

            rows = [];
            input.value = "";
            reason.value = "";

            if (error.status === 401) locked = true;

            if (mutation && (!error.status || error.status >= 500)) {
                uncertain = true;
                show("unknown_result", true);
            } else {
                show(error.status ? error.message : "Operation unavailable.", true);
            }

            render();
        }

        async function readPage() {
            rows = [];
            render();

            const data = await api(
                "approval_requests?limit=100&offset=" + offset,
                undefined,
                controller.signal
            );

            if (disposed) return;

            if (!data || !Array.isArray(data.items)
                || data.items.length > 100
                || data.limit !== 100 || data.offset !== offset
                || !data.items.every(validRow)
                || new Set(data.items.map(row => row.id)).size !== data.items.length) {
                throw new Error("Invalid response.");
            }

            rows = data.items;
            uncertain = false;
            render();
        }

        async function run(operation, mutation = false) {
            if (disposed || busy || locked || (mutation && uncertain)) return;

            busy = true;
            controller = new AbortController();
            updateControls();
            show("Loading...");

            try {
                await operation();

                if (!disposed) show(mutation ? "saved" : "Ready.");
            } catch (error) {
                handleError(error, mutation);
            } finally {
                controller = null;
                busy = false;

                if (!disposed) updateControls();
            }
        }

        form.addEventListener("submit", event => {
            event.preventDefault();

            if (disposed || busy || locked || uncertain) return;

            const id = input.value.trim();

            if (!(uuid.test(id) || hex.test(id))) {
                show("Check supplied values.", true);
                return;
            }

            if (!window.confirm(translate("confirm"))) return;

            run(async () => {
                const data = await api(
                    "approval_requests",
                    {leave_request_id: id},
                    controller.signal
                );

                if (disposed) return;

                if (!data || !uuid.test(data.id)
                    || data.leave_request_id !== id
                    || data.state !== "PENDING") {
                    throw new Error("Invalid response.");
                }

                input.value = "";
                offset = 0;
                await readPage();
            }, true);
        });

        editor.addEventListener("submit", event => {
            event.preventDefault();

            if (disposed || busy || locked || uncertain) return;

            const id = selected.value;
            const decision = action.value;
            const explanation = reason.value.trim();

            if (!rows.some(row => row.id === id && row.state === "PENDING")
                || !states.slice(1).includes(decision)
                || !explanation || explanation.length > 1000
                || /[\u0000-\u001f\u007f-\u009f]/.test(explanation)) {
                show("Check supplied values.", true);
                return;
            }

            if (!window.confirm(translate("confirm"))) return;

            run(async () => {
                const data = await api(
                    "approval_decisions",
                    {
                        approval_request_id: id,
                        action: decision,
                        reason: explanation
                    },
                    controller.signal
                );

                if (disposed) return;

                if (!data || !uuid.test(data.id)
                    || data.approval_request_id !== id
                    || data.decision !== decision) {
                    throw new Error("Invalid response.");
                }

                reason.value = "";
                await readPage();
            }, true);
        });

        const previous = button("Previous", () => {
            if (busy || locked || disposed || offset < 100) return;
            offset -= 100;
            run(readPage);
        });

        const next = button("Next", () => {
            if (busy || locked || disposed
                || rows.length !== 100 || offset >= 1000000) return;

            offset += 100;
            run(readPage);
        });

        toolbar.append(
            button("Refresh", () => run(readPage)),
            previous, next
        );

        selected.addEventListener("change", updateControls);

        panel.append(
            el("h3", translate("approvals")),
            toolbar, notice, wrap, form, editor,
            el("p", translate("grant_locked"), "ax-approval-lock")
        );

        host.replaceChildren(panel);
        run(readPage);

        return {
            dispose() {
                disposed = true;
                locked = true;

                if (controller) controller.abort();

                rows = [];
                input.value = "";
                reason.value = "";
                selected.replaceChildren();
                table.replaceChildren();
                panel.replaceChildren();
                host.replaceChildren();
            }
        };
    }

    window.AXApproval = Object.freeze({mount, translate});
})();
