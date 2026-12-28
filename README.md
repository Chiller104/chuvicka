# Chuvička

Jednoduchá detská chuvička v prehliadači. Tablet je kamera, iPhone sleduje obraz a zvuk.

**https://chiller104.github.io/chuvicka/**

## Použitie

1. Na oboch zariadeniach zapni Tailscale a otvor stránku.
2. Tablet: **Som pri dieťati (kamera)**, povoľ kameru a mikrofón. Zobrazí sa kód.
3. iPhone: **Chcem sledovať**, zadaj kód (stačí raz), **Nájsť** a ťukni na názov tabletu.

Hodiny vpravo hore posúva iba nová snímka videa. Ak zamrzne obraz, zastanú a sčervenajú. Výpadok appka hlási iba na obrazovke, bez pípania.

## Funkcie na telefóne

Bez líšt prehliadača: v Safari **Zdieľať → Pridať na plochu** a spúšťaj chuvičku z ikony (kód treba zadať raz znova).

- **Zvuk:** stále / pri plači (inak ticho) / vypnutý. Po pripojení je vždy „stále“.
- **Hlasitosť:** pruh ukazuje zvuk z izby. Žltou zarážkou nastavíš, od akej hlasitosti sa hlási „Dieťa sa ozýva“.
- **Hovoriť:** prenáša tvoj hlas do tabletu, po minúte sa sám vypne.
- **Nočné svetlo:** rozsvieti displej tabletu, aby kamera videla aj potme.
- **Celá obrazovka a zoom:** ikonka v rohu dá video na celú obrazovku a na šírku. Zväčšuj dvoma prstami alebo dvojitým ťuknutím, posúvaj jedným. Hodiny ostávajú vždy viditeľné a rovnako veľké.
- **Zosvetliť obraz:** tri stupne čiernobieleho zosvetlenia na noc. V úplnej tme nepomôže, kamera iPadu nemá infračervené svetlo.
- **Čierny displej:** zvuk beží ďalej, pri plači alebo výpadku sa displej rozsvieti.
- Batéria kamery sa ukáže len tam, kde ju prehliadač prezradí (Android, nie iPad).

## Ako to funguje

- Obraz a zvuk idú cez WebRTC priamo medzi zariadeniami, šifrovane.
- Webová stránka nevie prehľadať Tailscale sieť. Zariadenia sa preto nájdu cez verejné MQTT servery (EMQX, HiveMQ), správy sú šifrované kľúčom z kódu. Na nájdenie treba internet.
- STUN server Cloudflare pomáha nájsť priamu cestu, keď Tailscale adresu prehliadač neposkytne.
- Vľavo hore je po pripojení napísané `Tailscale` alebo `priamo` (iná priama cesta, napríklad domáca Wi-Fi).

## Obmedzenia

Obe stránky musia ostať otvorené v popredí so zapnutým displejom. Tablet nechaj na nabíjačke, aj s káblom aspoň 1 meter od postieľky; tlačidlo **Čierny displej** obrazovku začierni a kamera s mikrofónom bežia ďalej. Zamknutie tabletu kameru vypne. Nie je to certifikované zdravotnícke ani bezpečnostné zariadenie.

## Nasadenie

Appka je v priečinku `public/`. Každý push do `main` ju nasadí cez `.github/workflows/static.yml`.
