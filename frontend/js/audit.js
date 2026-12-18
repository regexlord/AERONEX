const auditWords = I18N.section("audit");
const auditEventId = I18N.section("event");
function auditLabel(){
    return (auditWords[$('language').value] || auditWords.en)[0];
}

async function renderAudit(c){

    const l = auditWords[$('language').value] || auditWords.en;
    const actor = user;

    const modules = {
        authentication:l[23],
        users:l[24],
        permissions:l[25],
        documents:l[26]
    };

    const results = {
        success:l[2],
        failed:l[3],
        denied:l[4]
    };

    c.innerHTML = `
        <section id="auditpanel">
            <div id="auditstats" class="audit-stats"></div>

            <form id="auditfilters">
                <input name="q" placeholder="${t(5)}" maxlength="200">
                <input name="username" placeholder="${t(1)}" maxlength="100">

                <select name="module">
                    <option value="">${l[5]}</option>
                    ${Object.entries(modules).map(([k,v])=>
                        `<option value="${k}">${esc(v)}</option>`
                    ).join('')}
                </select>

                <select name="result">
                    <option value="">${l[6]}</option>
                    ${Object.entries(results).map(([k,v])=>
                        `<option value="${k}">${esc(v)}</option>`
                    ).join('')}
                </select>

                <label>${l[7]} (UTC)
                    <input name="date_from" type="date">
                </label>

                <label>${l[8]} (UTC)
                    <input name="date_to" type="date">
                </label>

                <div class="audit-buttons">
                    <button type="submit">${l[9]}</button>
                    <button type="button" id="auditclear">${l[27]}</button>
                    <button type="button" id="auditrefresh">${l[10]}</button>
                </div>
            </form>

            <div id="auditerror" role="alert"></div>

            <div class="audit-table-wrap">
                <table class="um-table">
                    <thead>
                        <tr>
                            <th>${l[11]} (UTC)</th>
                            <th>${t(1)}</th>
                            <th>${l[12]}</th>
                            <th>${l[13]}</th>
                            <th>${l[14]}</th>
                            <th>${l[15]}</th>
                        </tr>
                    </thead>
                    <tbody id="auditrows"></tbody>
                </table>
            </div>

            <div class="audit-pagination">
                <button id="auditprev">${l[18]}</button>
                <span id="auditpage"></span>
                <button id="auditnext">${l[19]}</button>
            </div>

            <div id="auditdetail" hidden></div>
        </section>
    `;

    const panel = $('auditpanel');

    const alive = () =>
        panel.isConnected &&
        page === 'audit' &&
        user === actor &&
        user.role === '01';

    let current = 1;
    let pagesCount = 0;
    let requestId = 0;

    function pretty(value){
        if(value == null) return '-';

        try{
            return JSON.stringify(
                typeof value === 'string' ? JSON.parse(value) : value,
                null, 2
            );
        }catch{
            return String(value);
        }
    }

    function showDetail(r){
        const detail = $('auditdetail');

        detail.hidden = false;

        detail.innerHTML = `
            <h3>${esc(r.action)}</h3>
            <p>${esc(r.timestamp)} | ${esc(r.username || '-')}</p>
            <p>${auditEventId[$('language').value] || auditEventId.en}: ${esc(r.event_id)}</p>
            <p>${l[22]}: ${esc(r.target_type)} / ${esc(r.target_id)}</p>
            <div class="audit-snapshots">
                <div>
                    <strong>${l[16]}</strong>
                    <pre>${esc(pretty(r.old_value))}</pre>
                </div>
                <div>
                    <strong>${l[17]}</strong>
                    <pre>${esc(pretty(r.new_value))}</pre>
                </div>
            </div>
            <p>${esc(r.details || '')}</p>
            <button id="auditclose">${t(29)}</button>
        `;

        $('auditclose').onclick = () => {
            detail.hidden = true;
            detail.innerHTML = '';
        };

        detail.scrollIntoView({block:'nearest'});
    }

    async function load(){

        const id = ++requestId;

        $('auditerror').textContent = '';
        $('auditdetail').hidden = true;
        $('auditdetail').innerHTML = '';
        $('auditrows').textContent = '';
        $('auditpage').textContent = l[28];
        $('auditprev').disabled = true;
        $('auditnext').disabled = true;

        const params = new URLSearchParams();

        for(const [k,v] of new FormData($('auditfilters'))){
            if(String(v).trim()) params.set(k,v);
        }

        params.set('page',current);
        params.set('limit',50);

        try{
            const [stats,data] = await Promise.all([
                api('audit/stats'),
                api('audit/logs?'+params.toString())
            ]);

            if(!alive() || id !== requestId) return;

            pagesCount = data.pages;

            if(current > Math.max(1,pagesCount)){
                current = Math.max(1,pagesCount);
                return load();
            }

            $('auditstats').innerHTML = [
                [l[1],stats.total,''],
                [l[2],stats.results.success || 0,'success'],
                [l[3],stats.results.failed || 0,'failed'],
                [l[4],stats.results.denied || 0,'denied']
            ].map(([label,value,status])=>`
                <div>
                    <small>${esc(label)}</small>
                    <h2 class="audit-${status}">${esc(value)}</h2>
                </div>
            `).join('');

            $('auditrows').innerHTML = data.items.map((r,i)=>`
                <tr>
                    <td>${esc(r.timestamp)}</td>
                    <td>${esc(r.username || '-')}</td>
                    <td>${esc(modules[r.module] || r.module)}</td>
                    <td>${esc(r.action)}</td>
                    <td class="audit-${esc(r.result)}">
                        ${esc(results[r.result] || r.result)}
                    </td>
                    <td>
                        <button data-audit-index="${i}">
                            ${l[15]}
                        </button>
                    </td>
                </tr>
            `).join('');

            if(!data.items.length){
                $('auditrows').innerHTML =
                    `<tr><td colspan="6">${l[20]}</td></tr>`;
            }

            panel.querySelectorAll('[data-audit-index]')
                .forEach(b=>{
                    b.onclick=()=>showDetail(
                        data.items[Number(b.dataset.auditIndex)]
                    );
                });

            $('auditpage').textContent =
                `${l[21]} ${current} / ${Math.max(1,pagesCount)} | ${data.total}`;

            $('auditprev').disabled = current <= 1;
            $('auditnext').disabled = current >= pagesCount;

        }catch(e){

            if(!alive() || id !== requestId) return;

            $('auditstats').innerHTML = '';
            $('auditrows').innerHTML = '';
            $('auditpage').textContent = '';
            $('auditerror').textContent = t(24)+' - '+e.message;
        }
    }

    $('auditfilters').onsubmit = e => {
        e.preventDefault();
        current = 1;
        load();
    };

    $('auditclear').onclick = () => {
        $('auditfilters').reset();
        current = 1;
        load();
    };

    $('auditrefresh').onclick = () => load();

    $('auditprev').onclick = () => {
        if(current > 1){
            current--;
            load();
        }
    };

    $('auditnext').onclick = () => {
        if(current < pagesCount){
            current++;
            load();
        }
    };

    await load();
}
