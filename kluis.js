
// ======================================
// WACHTWOORDEN GENERATOR
// BEVEILIGDE WACHTWOORDKLUIS
// ======================================


// ======================================
// BEVEILIGINGSINSTELLINGEN
// ======================================

const KLUIS_INSTELLINGEN = {

    ITERATIES: 600000,

    SLEUTEL_LENGTE: 256,

    ALGORITME: "AES-GCM"

};


// ======================================
// HUIDIGE SESSIE
// ======================================

let kluisSleutel = null;

let kluisOntgrendeld = false;


// ======================================
// WILLEKEURIGE DATA
// ======================================

function willekeurigeData(lengte) {

    const data =
        new Uint8Array(lengte);

    crypto.getRandomValues(data);

    return data;

}


// ======================================
// SALT MAKEN
// ======================================

function nieuweSalt() {

    return willekeurigeData(16);

}


// ======================================
// ENCRYPTIESLEUTEL MAKEN
// ======================================

async function encryptieSleutelMaken(
    hoofdwachtwoord,
    salt
) {

    const encoder =
        new TextEncoder();


    const wachtwoordData =
        encoder.encode(hoofdwachtwoord);


    const basisSleutel =
        await crypto.subtle.importKey(

            "raw",

            wachtwoordData,

            "PBKDF2",

            false,

            ["deriveKey"]

        );


    return crypto.subtle.deriveKey(

        {
            name: "PBKDF2",

            salt: salt,

            iterations:
                KLUIS_INSTELLINGEN.ITERATIES,

            hash: "SHA-256"

        },

        basisSleutel,

        {
            name: KLUIS_INSTELLINGEN.ALGORITME,

            length:
                KLUIS_INSTELLINGEN.SLEUTEL_LENGTE

        },

        false,

        [
            "encrypt",
            "decrypt"
        ]

    );

}

// ======================================
// GEGEVENS VERSLEUTELEN
// ======================================

async function gegevensVersleutelen(gegevens) {

    if (!kluisSleutel) {

        throw new Error(
            "De kluis is niet ontgrendeld."
        );

    }


    const encoder =
        new TextEncoder();


    const data =
        encoder.encode(
            JSON.stringify(gegevens)
        );


    const iv =
        willekeurigeData(12);


    const versleuteld =
        await crypto.subtle.encrypt(

            {
                name: "AES-GCM",
                iv: iv
            },

            kluisSleutel,

            data

        );


    return {

        iv: Array.from(iv),

        data: Array.from(
            new Uint8Array(versleuteld)
        )

    };

}


// ======================================
// GEGEVENS ONTSLEUTELEN
// ======================================

async function gegevensOntsleutelen(opslag) {

    if (!kluisSleutel) {

        throw new Error(
            "De kluis is niet ontgrendeld."
        );

    }


    const iv =
        new Uint8Array(opslag.iv);


    const data =
        new Uint8Array(opslag.data);


    const ontsleuteld =
        await crypto.subtle.decrypt(

            {
                name: "AES-GCM",
                iv: iv
            },

            kluisSleutel,

            data

        );


    const decoder =
        new TextDecoder();


    return JSON.parse(
        decoder.decode(ontsleuteld)
    );

}

// ======================================
// INDEXEDDB - BEVEILIGDE OPSLAG
// ======================================

const KLUIS_DATABASE_NAAM =
    "WachtwoordenKluis";

const KLUIS_DATABASE_VERSIE = 1;

let kluisDatabase = null;


// ======================================
// DATABASE OPENEN
// ======================================

function kluisDatabaseOpenen() {

    if (kluisDatabase) {

        return Promise.resolve(kluisDatabase);

    }

    return new Promise((resolve, reject) => {

        const aanvraag = indexedDB.open(

            KLUIS_DATABASE_NAAM,

            KLUIS_DATABASE_VERSIE

        );


        aanvraag.onupgradeneeded = (event) => {

            const database =
                event.target.result;


            if (
                !database.objectStoreNames.contains(
                    "instellingen"
                )
            ) {

                database.createObjectStore(
                    "instellingen",
                    {
                        keyPath: "id"
                    }
                );

            }


            if (
                !database.objectStoreNames.contains(
                    "wachtwoorden"
                )
            ) {

                database.createObjectStore(
                    "wachtwoorden",
                    {
                        keyPath: "id"
                    }
                );

            }

        };

        aanvraag.onsuccess = () => {

    kluisDatabase =
        aanvraag.result;


    kluisDatabase.onversionchange = () => {

        kluisDatabase.close();

        kluisDatabase = null;

    };


    resolve(kluisDatabase);

};
        


        aanvraag.onerror = () => {

            reject(aanvraag.error);

        };

    });

}


// ======================================
// GEGEVENS OPSLAAN
// ======================================

function kluisOpslaan(
    opslagNaam,
    gegevens
) {

    return new Promise((resolve, reject) => {

        const transactie =
            kluisDatabase.transaction(
                opslagNaam,
                "readwrite"
            );


        const opslag =
            transactie.objectStore(
                opslagNaam
            );


        opslag.put(gegevens);


        transactie.oncomplete = () => {

            resolve(true);

        };


        transactie.onerror = () => {

            reject(transactie.error);

        };


        transactie.onabort = () => {

            reject(transactie.error);

        };

    });

}


// ======================================
// GEGEVENS OPHALEN
// ======================================

function kluisOphalen(
    opslagNaam,
    id
) {

    return new Promise((resolve, reject) => {

        const transactie =
            kluisDatabase.transaction(
                opslagNaam,
                "readonly"
            );


        const opslag =
            transactie.objectStore(
                opslagNaam
            );


        const aanvraag =
            opslag.get(id);


        aanvraag.onsuccess = () => {

            resolve(
                aanvraag.result || null
            );

        };


        aanvraag.onerror = () => {

            reject(aanvraag.error);

        };

    });

}
// ======================================
// HOOFDWACHTWOORD INSTELLEN
// ======================================

const KLUIS_CONTROLETEKST =
    "WachtwoordenKluis-controle-v1";


async function kluisInstellen(hoofdwachtwoord) {

    if (hoofdwachtwoord.length < 14) {

        throw new Error(
            "Gebruik minimaal 14 tekens voor je hoofdwachtwoord."
        );

    }


    if (!kluisDatabase) {

        await kluisDatabaseOpenen();

    }


    const bestaandeInstellingen =
        await kluisOphalen(
            "instellingen",
            "beveiliging"
        );


    if (bestaandeInstellingen) {

        throw new Error(
            "Er is al een hoofdwachtwoord ingesteld."
        );

    }


    const salt =
        nieuweSalt();


    const sleutel =
        await encryptieSleutelMaken(
            hoofdwachtwoord,
            salt
        );


    kluisSleutel = sleutel;


    try {

        const controle =
            await gegevensVersleutelen({

                controle: KLUIS_CONTROLETEKST

            });


        await kluisOpslaan(
            "instellingen",
            {
                id: "beveiliging",

                salt: Array.from(salt),

                controle: controle

            }
        );


        kluisOntgrendeld = true;

        kluisTimerOpnieuwStarten();


    } catch (fout) {

        kluisSleutel = null;

        kluisOntgrendeld = false;

        throw fout;

    }

}


// ======================================
// HOOFDWACHTWOORD CONTROLEREN
// ======================================

async function kluisOntgrendelen(hoofdwachtwoord) {

    if (!kluisDatabase) {

        await kluisDatabaseOpenen();

    }


    const instellingen =
        await kluisOphalen(
            "instellingen",
            "beveiliging"
        );


    if (!instellingen) {

        return false;

    }


    const salt =
        new Uint8Array(
            instellingen.salt
        );


    const sleutel =
        await encryptieSleutelMaken(
            hoofdwachtwoord,
            salt
        );


    try {

        const encoder =
            new TextDecoder();


        const ontsleuteld =
            await crypto.subtle.decrypt(

                {
                    name: "AES-GCM",

                    iv: new Uint8Array(
                        instellingen.controle.iv
                    )

                },

                sleutel,

                new Uint8Array(
                    instellingen.controle.data
                )

            );

            const controle =
        JSON.parse(
        encoder.decode(ontsleuteld)
        );


      if (
    controle.controle !==
    KLUIS_CONTROLETEKST
) {

    kluisSleutel = null;

    kluisOntgrendeld = false;

    return false;

}


        kluisSleutel = sleutel;

        kluisOntgrendeld = true;

        kluisTimerOpnieuwStarten();

        return true;


    } catch (fout) {

        kluisSleutel = null;

        kluisOntgrendeld = false;

        return false;

    }

}
// ======================================
// AUTOMATISCH VERGRENDELEN
// ======================================

const KLUIS_INACTIVITEIT =
    5 * 60 * 1000;

let kluisSessieTimer = null;


// ======================================
// TIMER OPNIEUW STARTEN
// ======================================

function kluisTimerOpnieuwStarten() {

    if (!kluisOntgrendeld) {
        return;
    }

    clearTimeout(kluisSessieTimer);

    kluisSessieTimer = setTimeout(
        kluisVergrendelen,
        KLUIS_INACTIVITEIT
    );

}


// ======================================
// KLUIS VERGRENDELEN
// ======================================

function kluisVergrendelen() {

    clearTimeout(kluisSessieTimer);

    kluisSessieTimer = null;

    kluisSleutel = null;

    kluisOntgrendeld = false;

    document.dispatchEvent(
        new CustomEvent("kluis-vergrendeld")
    );

}


// ======================================
// ACTIVITEIT CONTROLEREN
// ======================================

[
    "pointerdown",
    "keydown",
    "touchstart",
    "scroll"
].forEach((gebeurtenis) => {

    document.addEventListener(
        gebeurtenis,
        kluisTimerOpnieuwStarten
    );

});
// ======================================
// WACHTWOORD OPSLAAN
// ======================================

async function wachtwoordOpslaan(gegevens) {

    if (!kluisOntgrendeld) {

        throw new Error(
            "Ontgrendel eerst de kluis."
        );

    }

    const versleuteld =
        await gegevensVersleutelen(gegevens);

    const record = {

        id: gegevens.id,

        versleuteld: versleuteld,

        aangemaakt: gegevens.aangemaakt || Date.now()

    };

    await kluisOpslaan(
        "wachtwoorden",
        record
    );

}


// ======================================
// ALLE WACHTWOORDEN OPHALEN
// ======================================

function wachtwoordenOphalen() {

    if (!kluisOntgrendeld) {

        throw new Error(
            "Ontgrendel eerst de kluis."
        );

    }

    return new Promise((resolve, reject) => {

        const transactie =
            kluisDatabase.transaction(
                "wachtwoorden",
                "readonly"
            );

        const opslag =
            transactie.objectStore(
                "wachtwoorden"
            );

        const aanvraag =
            opslag.getAll();

        aanvraag.onsuccess = async () => {

            try {

                const resultaten = [];

                for (const record of aanvraag.result) {

                    const gegevens =
                        await gegevensOntsleutelen(
                            record.versleuteld
                        );

                    resultaten.push(gegevens);

                }

                resolve(resultaten);

            } catch (fout) {

                reject(fout);

            }

        };

        aanvraag.onerror = () => {

            reject(aanvraag.error);

        };

    });

}


// ======================================
// WACHTWOORD VERWIJDEREN
// ======================================

function wachtwoordVerwijderen(id) {

    if (!kluisOntgrendeld) {

        throw new Error(
            "Ontgrendel eerst de kluis."
        );

    }

    return new Promise((resolve, reject) => {

        const transactie =
            kluisDatabase.transaction(
                "wachtwoorden",
                "readwrite"
            );

        const opslag =
            transactie.objectStore(
                "wachtwoorden"
            );

        opslag.delete(id);

        transactie.oncomplete = () => {

            resolve(true);

        };

        transactie.onerror = () => {

            reject(transactie.error);

        };

    });

}
// ======================================
// KLUIS OPENEN EN BEDIENEN
// ======================================

document.addEventListener("DOMContentLoaded", () => {

    const openKnop =
        document.getElementById("kluisOpenenKnop");

    const terugKnop =
        document.getElementById("terugNaarGeneratorKnop");

    const ontgrendelKnop =
        document.getElementById("kluisOntgrendelKnop");

    const generator =
        document.querySelector(".generator");

    const scherm =
        document.getElementById("kluisScherm");

    const wachtwoordVeld =
        document.getElementById("kluisHoofdwachtwoord");

    const bevestigingVeld =
        document.getElementById("kluisHoofdwachtwoordBevestigen");

    const uitleg =
        document.getElementById("kluisUitleg");

    const foutmelding =
        document.getElementById("kluisFoutmelding");

    const inlogScherm =
        document.getElementById("kluisInlogScherm");

    const kluisInhoud =
        document.getElementById("kluisInhoud");

   
    // ==================================
    // KLUIS OPENEN
    // ==================================

    openKnop.addEventListener("click", async () => {

        try {

            await kluisDatabaseOpenen();

            generator.hidden = true;

            scherm.hidden = false;

            wachtwoordVeld.value = "";

            bevestigingVeld.value = "";

            foutmelding.textContent = "";

            inlogScherm.hidden = false;

            kluisInhoud.hidden = true;


            const instellingen =
                await kluisOphalen(
                    "instellingen",
                    "beveiliging"
                );


            if (!instellingen) {

                uitleg.textContent =
                    "Maak een hoofdwachtwoord aan van minimaal 14 tekens.";

                bevestigingVeld.hidden = false;

                ontgrendelKnop.textContent =
                    "🔐 Kluis instellen";

            } else {

                uitleg.textContent =
                    "Voer je hoofdwachtwoord in.";

                bevestigingVeld.hidden = true;

                ontgrendelKnop.textContent =
                    "🔓 Kluis openen";

            }

            wachtwoordVeld.focus();

        } catch (fout) {

            foutmelding.textContent =
                "De kluis kon niet worden geopend.";

        }

    });


    // ==================================
    // HOOFDWACHTWOORD CONTROLEREN
    // ==================================

    ontgrendelKnop.addEventListener("click", async () => {

        const hoofdwachtwoord =
            wachtwoordVeld.value;

        foutmelding.textContent = "";


        if (!hoofdwachtwoord) {

            foutmelding.textContent =
                "Vul je hoofdwachtwoord in.";

            return;

        }


        ontgrendelKnop.disabled = true;


        try {

            const instellingen =
                await kluisOphalen(
                    "instellingen",
                    "beveiliging"
                );


            if (!instellingen) {

                if (
                    hoofdwachtwoord !==
                    bevestigingVeld.value
                ) {

                    foutmelding.textContent =
                        "De hoofdwachtwoorden zijn niet hetzelfde.";

                    return;

                }


                await kluisInstellen(
                    hoofdwachtwoord
                );

            } else {

                const gelukt =
                    await kluisOntgrendelen(
                        hoofdwachtwoord
                    );


                if (!gelukt) {

                    foutmelding.textContent =
                        "Het hoofdwachtwoord is niet juist.";

                    return;

                }

            }


            wachtwoordVeld.value = "";

            bevestigingVeld.value = "";

            inlogScherm.hidden = true;

            kluisInhoud.hidden = false;

            await kluisLijstWeergeven();


        } catch (fout) {

            foutmelding.textContent =
                fout.message ||
                "Er ging iets mis bij het openen van de kluis.";

        } finally {

            ontgrendelKnop.disabled = false;

        }

    });


    // ==================================
    // TERUG NAAR GENERATOR
    // ==================================

    terugKnop.addEventListener("click", () => {

        kluisVergrendelen();

        wachtwoordVeld.value = "";

        bevestigingVeld.value = "";

        scherm.hidden = true;

        generator.hidden = false;

    });

});

// ======================================
// ACCOUNTS OPSLAAN EN TONEN
// ======================================

let kluisAccountBewerkenId = null;

let kluisAccountBewerkenAangemaakt = null;

async function kluisLijstWeergeven() {

    const lijst = document.getElementById(
        "kluisWachtwoordenLijst"
    );

    lijst.replaceChildren();

    const accounts = await wachtwoordenOphalen();

    if (accounts.length === 0) {

        lijst.textContent =
            "Je hebt nog geen accounts opgeslagen.";

        return;
    }

    accounts.sort((a, b) =>
        a.naam.localeCompare(b.naam)
    );

    accounts.forEach((account) => {

        const kaart = document.createElement("div");

        kaart.className = "kluis-account";


        const titel = document.createElement("h3");

        titel.textContent = account.naam;


        const gebruikersnaam = document.createElement("p");

        gebruikersnaam.textContent =
            "Gebruikersnaam: " + account.gebruikersnaam;


        const gebruikersnaamKnop =
            document.createElement("button");

        gebruikersnaamKnop.type = "button";

        gebruikersnaamKnop.textContent =
            "📋 Kopieer gebruikersnaam";

        gebruikersnaamKnop.addEventListener("click", async () => {

            await kluisTekstKopieren(
                account.gebruikersnaam,
                gebruikersnaamKnop
            );

        });

        // WACHTWOORD TONEN OF VERBERGEN

const wachtwoordWeergave =
    document.createElement("p");

wachtwoordWeergave.textContent =
    "Wachtwoord: ••••••••";

let wachtwoordZichtbaar = false;

const tonenKnop =
    document.createElement("button");

tonenKnop.type = "button";

tonenKnop.textContent =
    "👁️ Wachtwoord tonen";

tonenKnop.addEventListener("click", () => {

    wachtwoordZichtbaar = !wachtwoordZichtbaar;

    if (wachtwoordZichtbaar) {

        wachtwoordWeergave.textContent =
            "Wachtwoord: " + account.wachtwoord;

        tonenKnop.textContent =
            "🙈 Wachtwoord verbergen";

    } else {

        wachtwoordWeergave.textContent =
            "Wachtwoord: ••••••••";

        tonenKnop.textContent =
            "👁️ Wachtwoord tonen";

    }

});

        const wachtwoordKnop =
            document.createElement("button");

        wachtwoordKnop.type = "button";

        wachtwoordKnop.textContent =
            "🔑 Kopieer wachtwoord";

        wachtwoordKnop.addEventListener("click", async () => {

            await kluisTekstKopieren(
                account.wachtwoord,
                wachtwoordKnop
            );

        });


       const bewerkenKnop =
    document.createElement("button");

bewerkenKnop.type = "button";
bewerkenKnop.textContent = "✏️ Bewerken";

bewerkenKnop.addEventListener("click", () => {

    kluisAccountBewerkenId = account.id;

    kluisAccountBewerkenAangemaakt =
    account.aangemaakt;

    document.getElementById("accountNaam").value =
        account.naam;

    document.getElementById("accountGebruikersnaam").value =
        account.gebruikersnaam;

    document.getElementById("accountWachtwoord").value =
        account.wachtwoord;

    document.getElementById("nieuwWachtwoordFormulier").hidden =
        false;

    document.getElementById("accountMelding").textContent =
        "Je bewerkt nu: " + account.naam;

    document.getElementById("accountOpslaanKnop").textContent =
        "💾 Wijzigingen opslaan";

});


const verwijderenKnop =
    document.createElement("button");

verwijderenKnop.type = "button";
verwijderenKnop.textContent = "🗑️ Verwijderen";

verwijderenKnop.addEventListener("click", async () => {

    if (!confirm("Weet je zeker dat je dit account wilt verwijderen?")) {
        return;
    }

    try {

        await wachtwoordVerwijderen(account.id);

        await kluisLijstWeergeven();

    } catch (fout) {

        alert("Verwijderen is niet gelukt.");

    }

});


kaart.append(
    titel,
    gebruikersnaam,
    gebruikersnaamKnop,
    wachtwoordWeergave,
    tonenKnop,
    wachtwoordKnop,
    bewerkenKnop,
    verwijderenKnop
);

        lijst.appendChild(kaart);

    });

}


// ======================================
// TEKST KOPIËREN
// ======================================

async function kluisTekstKopieren(tekst, knop) {

    try {

        await navigator.clipboard.writeText(tekst);

        const oudeTekst = knop.textContent;

        knop.textContent = "✅ Gekopieerd!";

        setTimeout(() => {

            knop.textContent = oudeTekst;

        }, 1500);

    } catch (fout) {

        knop.textContent =
            "Kopiëren is niet gelukt.";

    }

}


// ======================================
// NIEUW ACCOUNT TOEVOEGEN
// ======================================

document.addEventListener("DOMContentLoaded", () => {

    const nieuwKnop =
        document.getElementById("nieuwWachtwoordKnop");

    const formulier =
        document.getElementById("nieuwWachtwoordFormulier");

    const opslaanKnop =
        document.getElementById("accountOpslaanKnop");

    const annulerenKnop =
        document.getElementById("accountAnnulerenKnop");

    const naamVeld =
        document.getElementById("accountNaam");

    const gebruikersnaamVeld =
        document.getElementById("accountGebruikersnaam");

    const wachtwoordVeld =
        document.getElementById("accountWachtwoord");

    const melding =
        document.getElementById("accountMelding");

    // ======================================
// SCHERM WISSEN BIJ VERGRENDELEN
// ======================================

document.addEventListener(
    "kluis-vergrendeld",
    () => {

        document.getElementById(
            "kluisInhoud"
        ).hidden = true;

        document.getElementById(
            "kluisInlogScherm"
        ).hidden = false;

        document.getElementById(
            "kluisHoofdwachtwoord"
        ).value = "";

        document.getElementById(
            "kluisHoofdwachtwoordBevestigen"
        ).value = "";

        document.getElementById(
            "kluisFoutmelding"
        ).textContent =
            "Je kluis is vergrendeld. Voer je hoofdwachtwoord opnieuw in.";

        document.getElementById(
            "kluisWachtwoordenLijst"
        ).replaceChildren();

        formulier.hidden = true;

        naamVeld.value = "";

        gebruikersnaamVeld.value = "";

        wachtwoordVeld.value = "";

        melding.textContent = "";

        kluisAccountBewerkenId = null;

        kluisAccountBewerkenAangemaakt = null;

        opslaanKnop.textContent =
            "💾 Account opslaan";

    }
);

    nieuwKnop.addEventListener("click", () => {

        formulier.hidden = false;

        melding.textContent = "";

        naamVeld.focus();

    });


    annulerenKnop.addEventListener("click", () => {

        formulier.hidden = true;

        naamVeld.value = "";

        gebruikersnaamVeld.value = "";

        wachtwoordVeld.value = "";

        kluisAccountBewerkenId = null;

        kluisAccountBewerkenAangemaakt = null;

        opslaanKnop.textContent =
            "💾 Account opslaan";

        melding.textContent = "";

    });


    opslaanKnop.addEventListener("click", async () => {

        if (!kluisOntgrendeld) {

            melding.textContent =
                "Ontgrendel eerst de kluis.";

            return;

        }


        const naam = naamVeld.value.trim();

        const gebruikersnaam =
            gebruikersnaamVeld.value.trim();

        const wachtwoord =
            wachtwoordVeld.value;


        if (!naam || !gebruikersnaam || !wachtwoord) {

            melding.textContent =
                "Vul alle drie de velden in.";

            return;

        }


        opslaanKnop.disabled = true;


        try {

            const account = {

                id: kluisAccountBewerkenId || crypto.randomUUID(),

                naam: naam,

                gebruikersnaam: gebruikersnaam,

                wachtwoord: wachtwoord,

                aangemaakt:
                kluisAccountBewerkenAangemaakt || Date.now()

                };


            await wachtwoordOpslaan(account);

            await kluisLijstWeergeven();


            naamVeld.value = "";

            gebruikersnaamVeld.value = "";

            wachtwoordVeld.value = "";

            formulier.hidden = true;

            kluisAccountBewerkenId = null;

            kluisAccountBewerkenAangemaakt = null;

            opslaanKnop.textContent =
                "💾 Account opslaan";

            melding.textContent =
                "Account veilig opgeslagen!";


        } catch (fout) {

            melding.textContent =
                "Opslaan is niet gelukt.";

        } finally {

            opslaanKnop.disabled = false;

        }

    });

});