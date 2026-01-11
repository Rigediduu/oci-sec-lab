# OCI Security Lab – IAM, verkkoturva ja regressiotestaus

## Tavoite
Tämän labran tavoitteena on osoittaa perustason käytännön osaamista OCI-ympäristön tietoturvasta: vähimmän oikeuden periaate (least privilege), verkon perussuojaus, audit-logit sekä muutosten varmentaminen hyvin yksinkertaisella regressiotestauksella. README saattaa sisältää ylimääräisiä huomioita itselleni.

## Rajaus
Harjoitus on rajattu yhteen compartmentiin ja yhteen compute-instanssiin. Tarkoitus on pitää kokonaisuus mahdollisimman selkeänä ja helposti auditoitavana.

---

## Ympäristö

- **Region:** Sweden Central (Stockholm)
- **Compartment:** `sec-lab`

### Resurssit

- **Compute**
  - 1 instanssi: `sec-lab-instance` (Oracle Linux)
  - 1 boot volume: `sec-lab-instance (Boot Volume)` (salattu)
 
- **Verkko**
  - VCN: `sec-lab-vcn`
  - Subnet: `sec-lab-vcn-subnet` (public)
  - Internet Gateway: `sec-lab-igw`
  - Route Table: `Default Route Table for sec-lab-vcn` (0.0.0.0/0 → IGW)
  - Security List: `Default Security List for sec-lab-vcn`
  - VNIC: `sec-lab-vnic`
  - Public IP: `publicip20260109161341` (assigned)

- **IAM**
  - Policy: `developers-compute-policy`
  - Policy: `security-review-readonly`
 
- **Valvonta**
  - Audit-logit käytössä (OCI Audit)

---

## Verkkokonfiguraatio

### Reititys

- `0.0.0.0/0` reititetään Internet Gatewayn (IGW) kautta, jotta instanssille saatiin hallinnollinen yhteys (SSH).

### Ingress (Security List)

- **SSH (TCP/22):** lähde `0.0.0.0/0` (harjoitusasetus)
- **ICMP:** rajatut tyypit (verkkojen toimivuuden varmistamiseen)

> SSH on tässä labrassa avoinna `0.0.0.0/0` käytännön syistä. Tuotantoympäristössä rajaisin SSH:n vähintään omaan IP:hen (`/32`) tai käyttäisin Bastion- tai VPN-ratkaisua.

---

## IAM-malli (least privilege)

### Roolit

**Developers**

- Tarkoitus: resurssin perusnäkyvyys ilman hallinnollisia oikeuksia.
- Toteutus: compute-instanssien *read*-tason oikeudet compartmentissa `sec-lab`.

**Security-Review**

- Tarkoitus: riippumaton tarkastus (näkyvyys + audit), ei muutosoikeuksia.
- Toteutus: *read* `all-resources` + *read* `audit-events` compartmentissa `sec-lab`.

---

## Käyttöoikeustestit

### Developers (dev-user)

- Instanssin katselu: **OK**
- Instanssin käynnistys/pysäytys: **EI** (kiristyksen jälkeen - ennen kiristystä **OK**)
- Instanssin poisto (terminate): **EI**
- VNIC-/verkkotietojen katselu: **EI**
  - Console näytti virheen tyyliin: _Authorization failed or requested resource not found_

### Security-Review (sec-user)

- Instanssin katselu: **OK**
- VNIC-/verkkotietojen katselu: **OK**
- Audit-lokien katselu: **OK**
- Resurssien muokkaus (start/stop/terminate jne.): **EI**

Tulos: roolit erosivat selvästi toisistaan (operatiivinen näkyvyys vs. tarkastus).

---

## Konfiguraatiomuutos ja regressiotestaus

### Lähtötilanne

- Developers pystyi näkemään instanssin, mutta ei poistamaan sitä eikä pääsemään verkkoon käsiksi.
- Security-Review näki resurssit ja audit-logit, mutta ei voinut muokata mitään.

### Tehty muutos

- Developers-oikeuksia kiristettiin:
  - `use instances` → `read instances`

### Regressiotesti (lähinnä konseptuaalinen - tehty muutos todella vähäinen - ei odotettavaa, että olisi "rikkonut" aiempaa toiminnallisuutta)

**dev-user**

- näkee instanssin: **OK**
- start/stop/terminate: **EI**
- VNIC/verkko: **EI**

**sec-user**

- näkee instanssin ja verkon: **OK**
- audit: **OK**
- muutokset: **EI**

Johtopäätös: kiristys paransi suojausta eikä rikkonut sallittua toiminnallisuutta (ei yllättävää).

---

## Auditointi

Audit-lokeista tarkastettiin sekä onnistuneet että estyneet toiminnot.

- **200**: toiminto onnistui (esim. sallittu luku tai haku)
- **4xx (esim. 400/403/404)**: toiminto epäonnistui tai resurssi ei ollut näkyvissä roolin oikeuksilla  
  - vastasi odotettua: estot näkyivät lokissa ja olivat jäljitettävissä käyttäjätasolle.

---

## Keskeiset opit

- Pienikin IAM-muutos voi vaikuttaa toiminnallisuuteen merkittävästi, joten regressiotestaus kannattaa tehdä aina.
  - (Huomio itselle: harjoittele myöhemmin esimerkkejä suuremmista muutoksista, jotka oikeasti rikkovat toiminnallisuutta)
- VNIC/verkko-oikeuksien erottaminen compute-oikeuksista vähentää riskiä, että kehittäjä muuttaa vahingossa kriittisiä verkkokonfiguraatioita.
  - Siis Developers saa käyttää palvelinta, mutta ei edes nähdä verkkokonfiguraatioita, eikä luonnollisesti muuttaa niitä.
    - Palvelimen käyttö ja verkon hallinta eri vastuita.
  - Yleiskonseptina jo ennestään selkeää, mutta käytännön esimerkki auttoi hahmottamaan kuinka vähäisiä yksittäisen käyttäjäryhmän oikeudet tiettyihin resursseihin voivat perustellusti olla.
- Audit-logit ovat käytännössä “totuuden lähde” siitä, mitä on tehty ja mitä on yritetty tehdä.
  - Odotettava löydös ja suurilta osin jo tuttua, mutta helppokäyttöisyys haussa ja lokien tulkinnassa uutta.

---

## Tuotantohuomiot

- SSH:n rajaaminen (`0.0.0.0/0` → oma IP tai bastion) olisi ensimmäisiä päivänselviä muutoksia tuotantoon vietäessä.
- Public subnet valittiin labran yksinkertaisuuden vuoksi; tuotannossa painotus olisi private-subnetteihin ja kerrokselliseen pääsynhallintaan.

---
