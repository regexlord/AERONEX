from pathlib import Path
import json
ROOT = Path(__file__).resolve().parent
LANGS = ['az','de','en','fr','hr','pl','tr','ru']
packs = {lang: json.loads((ROOT/'frontend/locales'/f'{lang}.json').read_text(encoding='utf-8')) for lang in LANGS}
base = packs['en']
errors = []
for lang, pack in packs.items():
    if set(pack) != set(base): errors.append(f'{lang}: section mismatch')
    for section, ref in base.items():
        val = pack.get(section)
        if isinstance(ref, list):
            if not isinstance(val,list) or len(val)!=len(ref):
                errors.append(f'{lang}/{section}: length mismatch'); continue
            pairs = enumerate(val)
        else: pairs = [(0,val)]
        for i, text in pairs:
            if not isinstance(text,str) or not text.strip() or '\ufffd' in text or '??' in text:
                errors.append(f'{lang}/{section}/{i}: invalid or missing text')
if errors:
    print('\n'.join(errors)); raise SystemExit(1)
print('TRANSLATION AUDIT: PASSED (structure and encoding only)')
for lang in LANGS:
    if lang=='en': continue
    same = [f'{k}/{i}' for k,v in base.items() if isinstance(v,list) for i,s in enumerate(v) if packs[lang][k][i]==s]
    print(f'{lang}: identical to English (review, may be valid): '+', '.join(same))
js = 'const I18N = (() => { const packs = '+json.dumps(packs,ensure_ascii=True)+';\n' + "const languages=Object.keys(packs); const get=(lang,section,index)=>{const p=packs[lang]||packs.en; const v=p[section]; const e=packs.en[section]; return index===undefined?(v||e):(v?.[index]||e?.[index]||'');}; const section=name=>Object.fromEntries(languages.map(lang=>[lang,Array.isArray(packs.en[name])?packs.en[name].map((_,i)=>get(lang,name,i)):get(lang,name)])); return {languages,get,section}; })();\n"
(ROOT/'frontend/js/i18n.js').write_text(js,encoding='utf-8')
