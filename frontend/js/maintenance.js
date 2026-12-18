(function () {
    "use strict";
    const words = {
        en:["Maintenance and work orders","Aircraft configuration","Aircraft key","Properties (JSON, optional)","Create version","Maintenance plan","Title","Due date","Create plan","Work order","Code","Classification","Component","Create order","Document record ID","Link document","Complete order","Selected folder","Scan filenames","Refresh","Result","Done","Request failed","Select","Work orders","Document links","Filename","Status","No matches","Confirm completion?","Folder name matching: ORDERCODE__description.pdf or ORDERCODE.pdf. File contents are not uploaded.","Loading","Too many files"],
        tr:["Bakım ve iş emirleri","Uçak konfigürasyonu","Uçak anahtarı","Özellikler (JSON, isteğe bağlı)","Sürüm oluştur","Bakım planı","Başlık","Termin","Plan oluştur","İş emri","Kod","Sınıflandırma","Bileşen","İş emri oluştur","Doküman kayıt ID","Doküman bağla","İş emrini tamamla","Seçili klasör","Dosya adlarını tara","Yenile","Sonuç","Tamamlandı","İstek başarısız","Seç","İş emirleri","Doküman bağlantıları","Dosya adı","Durum","Eşleşme yok","Tamamlansın mı?","Klasör eşleştirme: ISEMRIKODU__aciklama.pdf veya ISEMRIKODU.pdf. Dosya içeriği yüklenmez.","Yükleniyor","Çok fazla dosya"],
        de:["Wartung und Arbeitsaufträge","Flugzeugkonfiguration","Flugzeugschlüssel","Eigenschaften (JSON, optional)","Version erstellen","Wartungsplan","Titel","Fällig am","Plan erstellen","Arbeitsauftrag","Code","Klassifizierung","Komponente","Auftrag erstellen","Dokument-ID","Dokument verknüpfen","Auftrag abschließen","Gewählter Ordner","Dateinamen prüfen","Aktualisieren","Ergebnis","Erledigt","Anfrage fehlgeschlagen","Wählen","Arbeitsaufträge","Dokumentverknüpfungen","Dateiname","Status","Keine Treffer","Abschluss bestätigen?","Zuordnung: AUFTRAGSCODE__Beschreibung.pdf oder AUFTRAGSCODE.pdf. Keine Dateiinhalte werden hochgeladen.","Laden","Zu viele Dateien"],
        fr:["Maintenance et ordres de travail","Configuration aéronef","Clé aéronef","Propriétés (JSON, facultatif)","Créer une version","Plan de maintenance","Titre","Échéance","Créer le plan","Ordre de travail","Code","Classification","Composant","Créer l’ordre","ID du document","Lier le document","Terminer l’ordre","Dossier sélectionné","Scanner les noms","Actualiser","Résultat","Terminé","Échec de la requête","Sélectionner","Ordres de travail","Liens documents","Nom de fichier","Statut","Aucune correspondance","Confirmer la fin ?","Correspondance : CODE__description.pdf ou CODE.pdf. Aucun contenu n'est téléversé.","Chargement","Trop de fichiers"],
        az:["Texniki xidmət və iş əmrləri","Təyyarə konfiqurasiyası","Təyyarə açarı","Xüsusiyyətlər (JSON, istəyə bağlı)","Versiya yarat","Xidmət planı","Başlıq","Son tarix","Plan yarat","İş əmri","Kod","Təsnifat","Komponent","Əmr yarat","Sənəd ID","Sənədi bağla","Əmri tamamla","Seçilmiş qovluq","Fayl adlarını yoxla","Yenilə","Nəticə","Tamamlandı","Sorğu uğursuz oldu","Seç","İş əmrləri","Sənəd əlaqələri","Fayl adı","Status","Uyğunluq yoxdur","Tamamlansın?","Uyğunluq: EMRKODU__təsvir.pdf və ya EMRKODU.pdf. Fayl məzmunu yüklənmir.","Yüklənir","Çox fayl"],
        hr:["Održavanje i radni nalozi","Konfiguracija zrakoplova","Ključ zrakoplova","Svojstva (JSON, neobavezno)","Stvori verziju","Plan održavanja","Naslov","Rok","Stvori plan","Radni nalog","Kod","Klasifikacija","Komponenta","Stvori nalog","ID dokumenta","Poveži dokument","Završi nalog","Odabrana mapa","Skeniraj nazive","Osvježi","Rezultat","Gotovo","Zahtjev nije uspio","Odaberi","Radni nalozi","Veze dokumenata","Naziv datoteke","Status","Nema podudaranja","Potvrditi završetak?","Podudaranje: KOD__opis.pdf ili KOD.pdf. Sadržaj se ne prenosi.","Učitavanje","Previše datoteka"],
        pl:["Konserwacja i zlecenia pracy","Konfiguracja samolotu","Klucz samolotu","Właściwości (JSON, opcjonalnie)","Utwórz wersję","Plan konserwacji","Tytuł","Termin","Utwórz plan","Zlecenie pracy","Kod","Klasyfikacja","Komponent","Utwórz zlecenie","ID dokumentu","Powiąż dokument","Zakończ zlecenie","Wybrany folder","Skanuj nazwy","Odśwież","Wynik","Gotowe","Żądanie nieudane","Wybierz","Zlecenia pracy","Powiązania dokumentów","Nazwa pliku","Status","Brak dopasowań","Potwierdzić zakończenie?","Dopasowanie: KOD__opis.pdf lub KOD.pdf. Treści plików nie są przesyłane.","Ładowanie","Za dużo plików"],
        ru:["Обслуживание и наряды","Конфигурация самолёта","Ключ самолёта","Свойства (JSON, необязательно)","Создать версию","План обслуживания","Название","Срок","Создать план","Наряд","Код","Классификация","Компонент","Создать наряд","ID документа","Связать документ","Завершить наряд","Выбранная папка","Проверить имена файлов","Обновить","Результат","Готово","Ошибка запроса","Выбрать","Наряды","Связи документов","Имя файла","Статус","Нет совпадений","Подтвердить завершение?","Совпадение: КОД__описание.pdf или КОД.pdf. Содержимое файлов не загружается.","Загрузка","Слишком много файлов"]
    };
    function label() {
        return (words[document.getElementById("language").value] || words.en)[0];
    }
    function mount(host,options) {
        if (options.role !== "01") {host.replaceChildren();return {dispose(){}};}
        const t=words[document.getElementById("language").value] || words.en;
        const control=new AbortController();
        let disposed=false,busy=false;
        const node=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);return n;};
        const panel=node("section");panel.className="ax-operations ax-management";
        const notice=node("p");notice.setAttribute("role","status");notice.className="ax-management-notice";
        panel.append(notice);host.replaceChildren(panel);
        const forms=[];
        function form(title){
            const box=node("section");box.className="ax-management-editor";
            const f=node("form");f.className="ax-management-form";
            box.append(node("h3",title),f);panel.append(box);forms.push(f);return f;
        }
        function field(f,labelValue,kind="text"){
            const l=node("label",labelValue);const x=node(kind==="select"?"select":kind==="textarea"?"textarea":"input");
            if(x.tagName==="INPUT")x.type=kind;
            x.required=true;l.append(x);f.append(l);return x;
        }
        function button(parent,text,action,submit=false){
            const b=node("button",text);b.type=submit?"submit":"button";
            if(action)b.addEventListener("click",action);
            parent.append(b);return b;
        }
        function optionsFor(select,items,display){
            const previous=select.value;
            const first=node("option",t[23]);first.value="";select.replaceChildren(first);
            for(const item of items){const o=node("option",display(item));o.value=item.id;select.append(o);}
            if([...select.options].some(o=>o.value===previous))select.value=previous;
        }
        async function request(resource, method="GET", data){
            const init={method,credentials:"same-origin",cache:"no-store",signal:control.signal};
            if(data!==undefined){init.headers={"Content-Type":"application/json"};init.body=JSON.stringify(data);}
            const r=await fetch("/api/operations/"+resource,init);
            if(r.status===401||r.status===403){dispose();throw Error("Access");}
            if(!r.ok)throw Error(String(r.status));
            return r.json();
        }
        async function all(resource){
            const found=[];
            for(let offset=0;offset<10000;offset+=500){
                const data=await request(resource+"?limit=500&offset="+offset);
                if(!Array.isArray(data.items))throw Error("Invalid list");
                found.push(...data.items);
                if(data.items.length<500)return found;
            }
            throw Error("Too many items");
        }
        function table(target,headers,rows){
            const wrap=node("div");wrap.className="ax-management-table-wrap";const tab=node("table");
            const thead=node("thead"),head=node("tr");headers.forEach(h=>head.append(node("th",h)));thead.append(head);tab.append(thead);
            const tbody=node("tbody");for(const row of rows){const tr=node("tr");for(const v of row){const td=node("td");if(v instanceof HTMLElement)td.append(v);else td.textContent=String(v??"");tr.append(td);}tbody.append(tr);}
            tab.append(tbody);wrap.append(tab);target.replaceChildren(wrap);
        }
        async function action(fn){
            if(disposed||busy)return;
            busy=true;panel.setAttribute("aria-busy","true");
            panel.querySelectorAll("button,input,select,textarea").forEach(e=>e.disabled=true);
            notice.textContent=t[31];
            try{await fn();if(!disposed)notice.textContent=t[21];}
            catch(e){if(!disposed)notice.textContent=t[22]+": "+(e.message||"");}
            finally{busy=false;if(!disposed){panel.setAttribute("aria-busy","false");panel.querySelectorAll("button,input,select,textarea").forEach(e=>e.disabled=false);}}
        }
        // Configuration versions use the existing central configuration repository.
        let f=form(t[1]);const aircraft=field(f,t[2]),prop=field(f,t[3],"textarea");prop.value="[]";prop.required=false;
        button(f,t[4],null,true);
        f.addEventListener("submit",e=>{e.preventDefault();action(async()=>{await request("maintenance_configurations","POST",{aircraft_key:aircraft.value,properties:JSON.parse(prop.value||"[]")});await refresh();});});
        f=form(t[5]);const config=field(f,t[1],"select"),planTitle=field(f,t[6]),due=field(f,t[7],"date");
        button(f,t[8],null,true);
        f.addEventListener("submit",e=>{e.preventDefault();action(async()=>{await request("maintenance_plans","POST",{configuration_id:config.value,title:planTitle.value,due_date:due.value});await refresh();});});
        f=form(t[9]);const plan=field(f,t[5],"select"),component=field(f,t[12],"select"),code=field(f,t[10]),classification=field(f,t[11]),title=field(f,t[6]);
        button(f,t[13],null,true);
        f.addEventListener("submit",e=>{e.preventDefault();action(async()=>{await request("work_orders","POST",{plan_id:plan.value,component_id:component.value,code:code.value,classification:classification.value,title:title.value});await refresh();});});
        f=form(t[15]);const order=field(f,t[9],"select"),record=field(f,t[14],"number");record.min="1";record.max="9007199254740991";record.step="1";
        button(f,t[15],null,true);
        f.addEventListener("submit",e=>{e.preventDefault();action(async()=>{await request("work_order_documents","POST",{work_order_id:order.value,record_id:Number(record.value)});await refresh();});});
        f=form(t[16]);const completion=field(f,t[9],"select");
        button(f,t[16],null,true);
        f.addEventListener("submit",e=>{e.preventDefault();if(window.confirm(t[29]))action(async()=>{await request("work_order_completions","POST",{work_order_id:completion.value});await refresh();});});
        f=form(t[17]);const folder=field(f,t[17],"file");folder.setAttribute("webkitdirectory","");folder.multiple=true;
        f.append(node("p",t[30]));
        button(f,t[18],null,true);
        const matches=node("div");panel.append(matches);
        f.addEventListener("submit",e=>{
            e.preventDefault();action(async()=>{
                const paths=Array.from(folder.files, value=>value.webkitRelativePath);
                if(!paths.length||paths.length>5000||paths.some(p=>!p||p.length>400))throw Error(t[32]);
                const result=[];
                for(let i=0;i<paths.length;i+=20){
                    const part=await request("directory_scan","POST",{files:paths.slice(i,i+20)});
                    result.push(...part.items);
                }
                if(disposed)return;
                table(matches,[t[26],t[9],t[27],t[14],t[15]],result.map(item=>{
                    const link=node("button",t[15]);link.type="button";link.disabled=!item.record_id;
                    link.addEventListener("click",()=>{if(item.record_id)action(async()=>{await request("work_order_documents","POST",{work_order_id:item.work_order_id,record_id:item.record_id});await refresh();});});
                    return [item.filename,item.work_order_code,item.status,item.record_id,item.record_id?link:""];
                }));
            });
        });
        button(panel,t[19],()=>action(refresh));
        panel.append(node("h3",t[24]));const orders=node("div");panel.append(orders);
        panel.append(node("h3",t[25]));const links=node("div");panel.append(links);
        let plans=[],components=[],installations=[];
        function filterComponents(){
            const chosen=plans.find(p=>p.id===plan.value);
            const latest=new Map();
            for(const row of installations){
                const old=latest.get(row.component_id);
                if(!old||row.event_sequence>old.event_sequence)latest.set(row.component_id,row);
            }
            optionsFor(component,components.filter(c=>{
                const i=latest.get(c.id);
                return c.active===1&&chosen&&i&&i.event_type==="INSTALL"&&i.configuration_id===chosen.configuration_id;
            }),c=>c.serial_number);
        }
        plan.addEventListener("change",filterComponents);
        async function refresh(){
            const [configs,p,c,i,o,l]=await Promise.all([all("relation_configurations"),all("maintenance_plans"),all("components"),all("component_installations"),all("work_orders"),all("work_order_documents")]);
            if(disposed)return;
            plans=p;components=c;installations=i;
            optionsFor(config,configs,x=>x.aircraft_key+" v"+x.version);
            optionsFor(plan,plans,x=>x.title+" · "+x.aircraft_key+" · "+x.due_date);filterComponents();
            optionsFor(order,o.filter(x=>x.status==="OPEN"),x=>x.code+" · "+x.title);
            optionsFor(completion,o.filter(x=>x.status==="OPEN"),x=>x.code+" · "+x.title);
            table(orders,[t[10],t[6],t[11],t[12],t[7],t[27]],o.map(x=>[x.code,x.title,x.classification,x.part_number+" / "+x.serial_number,x.due_date,x.status]));
            table(links,[t[9],t[14],t[6],t[27]],l.map(x=>[x.work_order_code,x.record_id,x.document_title,x.status]));
        }
        function dispose(){if(disposed)return;disposed=true;control.abort();host.replaceChildren();}
        action(refresh);return {dispose};
    }
    window.AXMaintenance=Object.freeze({label,mount});
})();
