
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

async function gegevensVersleutelen(
    gegevens,
    sleutel = kluisSleutel
) {

    if (!sleutel) {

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

            sleutel,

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

async function gegevensOntsleutelen(
    opslag,
    sleutel = kluisSleutel
) {

    if (!sleutel) {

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

            sleutel,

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
// ALLE KLUISGEGEVENS OPHALEN
// ======================================

function kluisAllesOphalen(opslagNaam) {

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
            opslag.getAll();

        aanvraag.onsuccess = () => {

            resolve(
                aanvraag.result || []
            );

        };

        aanvraag.onerror = () => {

            reject(aanvraag.error);

        };

    });

}
// ======================================
// HOOFDWACHTWOORD VEILIG WIJZIGEN
// ======================================

async function kluisHoofdwachtwoordWijzigen(
    huidigHoofdwachtwoord,
    nieuwHoofdwachtwoord
) {

    if (nieuwHoofdwachtwoord.length < 14) {

        throw new Error(
            "Gebruik minimaal 14 tekens voor je nieuwe hoofdwachtwoord."
        );

    }


   // HUIDIG HOOFDWACHTWOORD CONTROLEREN

const oudeSessieSleutel = kluisSleutel;

const oudeSessieStatus = kluisOntgrendeld;


const huidigCorrect =
    await kluisOntgrendelen(
        huidigHoofdwachtwoord
    );


if (!huidigCorrect) {

    kluisSleutel = oudeSessieSleutel;

    kluisOntgrendeld = oudeSessieStatus;

    if (kluisOntgrendeld) {

        kluisTimerOpnieuwStarten();

    }

    throw new Error(
        "Je huidige hoofdwachtwoord is niet correct."
    );

}


const oudeSleutel =
    kluisSleutel;


    // BESTAANDE ACCOUNTS OPHALEN

    const oudeRecords =
        await new Promise((resolve, reject) => {

            const transactie =
                kluisDatabase.transaction(
                    "wachtwoorden",
                    "readonly"
                );

            const aanvraag =
                transactie
                    .objectStore("wachtwoorden")
                    .getAll();

            aanvraag.onsuccess = () => {

                resolve(aanvraag.result);

            };

            aanvraag.onerror = () => {

                reject(aanvraag.error);

            };

        });


    // NIEUWE SLEUTEL MAKEN

    const nieuweSaltWaarde =
    nieuweSalt();


   const nieuweSleutel =
    await encryptieSleutelMaken(
        nieuwHoofdwachtwoord,
        nieuweSaltWaarde
    );


    // ALLE ACCOUNTS OPNIEUW VERSLEUTELEN

    const nieuweRecords = [];

    for (const record of oudeRecords) {

        const gegevens =
            await gegevensOntsleutelen(
                record.versleuteld,
                oudeSleutel
            );


        const nieuweVersleuteling =
            await gegevensVersleutelen(
                gegevens,
                nieuweSleutel
            );


        nieuweRecords.push({

            id: record.id,

            versleuteld: nieuweVersleuteling,

            aangemaakt: record.aangemaakt

        });

    }


    // NIEUWE BEVEILIGINGSCONTROLE MAKEN

    const nieuweControle =
        await gegevensVersleutelen(

            {
                controle: KLUIS_CONTROLETEKST
            },

            nieuweSleutel

        );


    // ALLES SAMEN OPSLAAN IN ÉÉN TRANSACTIE

    await new Promise((resolve, reject) => {

        const transactie =
            kluisDatabase.transaction(
                ["wachtwoorden", "instellingen"],
                "readwrite"
            );


        const wachtwoordenOpslag =
            transactie.objectStore(
                "wachtwoorden"
            );


        const instellingenOpslag =
            transactie.objectStore(
                "instellingen"
            );


        nieuweRecords.forEach((record) => {

            wachtwoordenOpslag.put(record);

        });


        instellingenOpslag.put({

            id: "beveiliging",

            salt: Array.from(nieuweSaltWaarde), 

            controle: nieuweControle

        });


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


    // NIEUWE SLEUTEL ACTIEF MAKEN

    kluisSleutel =
        nieuweSleutel;

    kluisOntgrendeld = true;

    kluisTimerOpnieuwStarten();


    return true;

}

// ======================================
// VERSLEUTELDE BACK-UP MAKEN
// ======================================

async function kluisBackupMaken() {

    if (!kluisOntgrendeld || !kluisSleutel) {

        throw new Error(
            "Ontgrendel eerst de kluis."
        );

    }

    const instellingen =
        await kluisOphalen(
            "instellingen",
            "beveiliging"
        );

    const wachtwoorden =
        await kluisAllesOphalen(
            "wachtwoorden"
        );

    const backup = {

        formaat: "WachtwoordenGenerator-backup",

        versie: 1,

        aangemaakt: new Date().toISOString(),

        instellingen: instellingen,

        wachtwoorden: wachtwoorden

    };

    const bestand = new Blob(
        [
            JSON.stringify(
                backup,
                null,
                2
            )
        ],
        {
            type: "application/json"
        }
    );

    const bestandsnaam =
        "wachtwoorden-backup-" +
        new Date().toISOString().slice(0, 10) +
        ".json";

    const backupBestand = new File(
        [bestand],
        bestandsnaam,
        {
            type: "application/json"
        }
    );
    
const downloadUrl =
    URL.createObjectURL(bestand);

const downloadLink =
    document.createElement("a");

downloadLink.href = downloadUrl;

downloadLink.download = bestandsnaam;

document.body.appendChild(downloadLink);

downloadLink.click();

document.body.removeChild(downloadLink);

setTimeout(() => {

    URL.revokeObjectURL(downloadUrl);

}, 10000);

return true;

}
   

// ======================================
// VERSLEUTELDE BACK-UP HERSTELLEN
// ======================================

async function kluisBackupHerstellen(bestand) {

    if (!kluisOntgrendeld || !kluisSleutel) {
        throw new Error("Ontgrendel eerst de kluis.");
    }

    if (!bestand) {
        throw new Error("Selecteer een back-upbestand.");
    }

    const tekst = await bestand.text();

    let backup;

    try {
        backup = JSON.parse(tekst);
    } catch (fout) {
        throw new Error("Dit bestand is geen geldige back-up.");
    }

    if (
        backup.formaat !== "WachtwoordenGenerator-backup" ||
        backup.versie !== 1 ||
        !backup.instellingen ||
        !Array.isArray(backup.wachtwoorden)
    ) {
        throw new Error("Het back-upbestand heeft een onbekend formaat.");
    }

    let controle;

    try {
        controle = await gegevensOntsleutelen(
            backup.instellingen.controle,
            kluisSleutel
        );
    } catch (fout) {
        throw new Error(
            "Deze back-up hoort niet bij de huidige kluis."
        );
    }

    if (controle.controle !== KLUIS_CONTROLETEKST) {
        throw new Error(
            "Deze back-up hoort niet bij de huidige kluis."
        );
    }

    for (const account of backup.wachtwoorden) {

        if (!account.id || !account.versleuteld) {
            throw new Error(
                "Er staat een ongeldig account in de back-up."
            );
        }

        try {
            const gegevens = await gegevensOntsleutelen(
                account.versleuteld,
                kluisSleutel
            );

            if (
                !gegevens ||
                typeof gegevens.naam !== "string" ||
                typeof gegevens.gebruikersnaam !== "string" ||
                typeof gegevens.wachtwoord !== "string"
            ) {
                throw new Error("Ongeldige accountgegevens.");
            }

        } catch (fout) {
            throw new Error(
                "Een account in de back-up kan niet worden ontsleuteld."
            );
        }
    }

    const bestaandeInstellingen =
        await kluisOphalen("instellingen", "beveiliging");

    const bestaandeWachtwoorden =
        await kluisAllesOphalen("wachtwoorden");

    if (
        bestaandeInstellingen ||
        bestaandeWachtwoorden.length > 0
    ) {

        const bevestiging = confirm(
            "Let op: je huidige kluis wordt volledig vervangen door de back-up. Weet je zeker dat je wilt doorgaan?"
        );

        if (!bevestiging) {
            return false;
        }
    }

    await new Promise((resolve, reject) => {

        const transactie = kluisDatabase.transaction(
            ["instellingen", "wachtwoorden"],
            "readwrite"
        );

        const instellingenOpslag =
            transactie.objectStore("instellingen");

        const wachtwoordenOpslag =
            transactie.objectStore("wachtwoorden");

        instellingenOpslag.clear();
        wachtwoordenOpslag.clear();

        instellingenOpslag.put(backup.instellingen);

        backup.wachtwoorden.forEach(account => {
            wachtwoordenOpslag.put(account);
        });

        transactie.oncomplete = () => resolve();
        transactie.onerror = () => reject(transactie.error);
        transactie.onabort = () => reject(transactie.error);

    });

    kluisTimerOpnieuwStarten();

    return true;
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
// GOOGLE CSV IMPORTEREN
// ======================================

async function googleWachtwoordenImporteren(bestand) {

    if (!kluisOntgrendeld || !kluisSleutel) {
        throw new Error(
            "Ontgrendel eerst de kluis."
        );
    }

    if (!bestand) {
        throw new Error(
            "Selecteer eerst het Google CSV-bestand."
        );
    }

    const tekst = (await bestand.text())
        .replace(/^\uFEFF/, "");

    // CSV VOLLEDIG INLEZEN

    function csvInlezen(tekst) {

        const rijen = [];
        let rij = [];
        let veld = "";
        let tussenAanhalingstekens = false;

        for (let i = 0; i < tekst.length; i++) {

            const teken = tekst[i];

            if (teken === '"') {

                if (
                    tussenAanhalingstekens &&
                    tekst[i + 1] === '"'
                ) {
                    veld += '"';
                    i++;
                } else {
                    tussenAanhalingstekens =
                        !tussenAanhalingstekens;
                }

            } else if (
                teken === "," &&
                !tussenAanhalingstekens
            ) {

                rij.push(veld);
                veld = "";

            } else if (
                (teken === "\n" || teken === "\r") &&
                !tussenAanhalingstekens
            ) {

                rij.push(veld);
                rijen.push(rij);

                rij = [];
                veld = "";

                if (
                    teken === "\r" &&
                    tekst[i + 1] === "\n"
                ) {
                    i++;
                }

            } else {

                veld += teken;

            }
        }

        if (veld !== "" || rij.length > 0) {
            rij.push(veld);
            rijen.push(rij);
        }

        return rijen;
    }

    const rijen = csvInlezen(tekst);

    if (rijen.length < 2) {
        throw new Error(
            "Het CSV-bestand bevat geen wachtwoorden."
        );
    }

    const koppen = rijen[0].map(
        kop => kop.trim().toLowerCase()
    );

    const urlIndex = koppen.indexOf("url");
    const naamIndex = koppen.indexOf("name");
    const gebruikersnaamIndex =
        koppen.indexOf("username");
    const wachtwoordIndex =
        koppen.indexOf("password");

    if (
        urlIndex === -1 ||
        gebruikersnaamIndex === -1 ||
        wachtwoordIndex === -1
    ) {
        throw new Error(
            "De kolommen van het Google CSV-bestand zijn niet herkend."
        );
    }

    const bestaande =
        await wachtwoordenOphalen();

    const bestaandeAccounts = new Set(
        bestaande.map(account =>
            [
                (account.naam || "").trim().toLowerCase(),
                (account.gebruikersnaam || "").trim().toLowerCase()
            ].join("|")
        )
    );

    let opgeslagen = 0;
    let overgeslagen = 0;

    for (const velden of rijen.slice(1)) {

        if (velden.length <= wachtwoordIndex) {
            continue;
        }

        const website = velden[urlIndex] || "";

        const gebruikersnaam =
            velden[gebruikersnaamIndex] || "";

        const wachtwoord =
            velden[wachtwoordIndex] || "";

        const naam =
            naamIndex !== -1 && velden[naamIndex]
                ? velden[naamIndex]
                : website;

        if (!website || !wachtwoord) {
            overgeslagen++;
            continue;
        }

        const accountSleutel = [
            naam.trim().toLowerCase(),
            gebruikersnaam.trim().toLowerCase()
        ].join("|");

        if (bestaandeAccounts.has(accountSleutel)) {
            overgeslagen++;
            continue;
        }

        const id = crypto.randomUUID();

        await wachtwoordOpslaan({

            id: id,
            naam: naam,
            gebruikersnaam: gebruikersnaam,
            wachtwoord: wachtwoord,
            aangemaakt: Date.now()

        });

        bestaandeAccounts.add(accountSleutel);

        opgeslagen++;
    }

    return {
        opgeslagen: opgeslagen,
        overgeslagen: overgeslagen
    };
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
// KLUI ZOEKFUNCTIE
// ======================================

const kluisZoekenKnop =
    document.getElementById("kluisZoekenKnop");

const kluisZoekFormulier =
    document.getElementById("kluisZoekFormulier");

const kluisZoekveld =
    document.getElementById("kluisZoekveld");

const kluisZoekenWissenKnop =
    document.getElementById("kluisZoekenWissenKnop");

kluisZoekenKnop.addEventListener("click", () => {

    kluisZoekFormulier.hidden =
        !kluisZoekFormulier.hidden;

    if (!kluisZoekFormulier.hidden) {
        kluisZoekveld.focus();
    } else {
        kluisZoekveld.value = "";
        kluisLijstWeergeven();
    }

});

kluisZoekveld.addEventListener("input", () => {
    kluisLijstWeergeven();
});

kluisZoekenWissenKnop.addEventListener("click", () => {

    kluisZoekveld.value = "";

    kluisZoekveld.focus();

    kluisLijstWeergeven();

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

   let accounts = await wachtwoordenOphalen();

const zoekterm =
    document.getElementById("kluisZoekveld").value
        .trim()
        .toLowerCase();

if (zoekterm) {

    accounts = accounts.filter(account =>
        (account.naam || "").toLowerCase().includes(zoekterm) ||
        (account.gebruikersnaam || "").toLowerCase().includes(zoekterm)
    );

}

   if (accounts.length === 0) {

    if (zoekterm) {

        lijst.textContent =
            "Geen accounts gevonden.";

    } else {

        lijst.textContent =
            "Je hebt nog geen accounts opgeslagen.";

    }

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
        // ======================================
    // HOOFDWACHTWOORD WIJZIGEN - FORMULIER
    // ======================================

    const hoofdwachtwoordWijzigenKnop =
        document.getElementById(
            "hoofdwachtwoordWijzigenKnop"
        );

    const hoofdwachtwoordWijzigenFormulier =
        document.getElementById(
            "hoofdwachtwoordWijzigenFormulier"
        );

    const hoofdwachtwoordWijzigenAnnulerenKnop =
        document.getElementById(
            "hoofdwachtwoordWijzigenAnnulerenKnop"
        );


    hoofdwachtwoordWijzigenKnop.addEventListener(
        "click",
        () => {

            hoofdwachtwoordWijzigenFormulier.hidden = false;

            document.getElementById(
                "hoofdwachtwoordWijzigenMelding"
            ).textContent = "";

            document.getElementById(
                "huidigHoofdwachtwoord"
            ).focus();

        }
    );


    hoofdwachtwoordWijzigenAnnulerenKnop.addEventListener(
        "click",
        () => {

            hoofdwachtwoordWijzigenFormulier.hidden = true;

            document.getElementById(
                "huidigHoofdwachtwoord"
            ).value = "";

            document.getElementById(
                "nieuwHoofdwachtwoord"
            ).value = "";

            document.getElementById(
                "nieuwHoofdwachtwoordBevestigen"
            ).value = "";

            document.getElementById(
                "hoofdwachtwoordWijzigenMelding"
            ).textContent = "";

        }
    );
   // ======================================
// HOOFDWACHTWOORD WIJZIGEN OPSLAAN
// ======================================

const hoofdwachtwoordWijzigenOpslaanKnop =
    document.getElementById(
        "hoofdwachtwoordWijzigenOpslaanKnop"
    );


hoofdwachtwoordWijzigenOpslaanKnop.addEventListener(
    "click",
    async () => {

        const huidig =
            document.getElementById(
                "huidigHoofdwachtwoord"
            ).value;

        const nieuw =
            document.getElementById(
                "nieuwHoofdwachtwoord"
            ).value;

        const bevestigen =
            document.getElementById(
                "nieuwHoofdwachtwoordBevestigen"
            ).value;

        const melding =
            document.getElementById(
                "hoofdwachtwoordWijzigenMelding"
            );


        if (!huidig || !nieuw || !bevestigen) {

            melding.textContent =
                "Vul alle drie de wachtwoordvelden in.";

            return;

        }


        if (nieuw.length < 14) {

            melding.textContent =
                "Gebruik minimaal 14 tekens.";

            return;

        }


        if (nieuw !== bevestigen) {

            melding.textContent =
                "De nieuwe wachtwoorden zijn niet hetzelfde.";

            return;

        }


        if (huidig === nieuw) {

            melding.textContent =
                "Je nieuwe hoofdwachtwoord moet anders zijn.";

            return;

        }


        hoofdwachtwoordWijzigenOpslaanKnop.disabled = true;


        try {

            await kluisHoofdwachtwoordWijzigen(
                huidig,
                nieuw
            );


            melding.textContent =
                "Je hoofdwachtwoord is succesvol gewijzigd!";


            document.getElementById(
                "huidigHoofdwachtwoord"
            ).value = "";

            document.getElementById(
                "nieuwHoofdwachtwoord"
            ).value = "";

            document.getElementById(
                "nieuwHoofdwachtwoordBevestigen"
            ).value = "";


            await kluisLijstWeergeven();


        } catch (fout) {

            melding.textContent =
                fout.message ||
                "Het wijzigen is niet gelukt.";

        } finally {

            hoofdwachtwoordWijzigenOpslaanKnop.disabled = false;

        }

    }
); 
// ======================================
// BACK-UP MAKEN
// ======================================

const kluisBackupMakenKnop =
    document.getElementById(
        "kluisBackupMakenKnop"
    );

kluisBackupMakenKnop.addEventListener(
    "click",
    async () => {

        try {

            kluisBackupMakenKnop.disabled = true;

            await kluisBackupMaken();

            alert(
                "Je versleutelde back-up is aangemaakt."
            );

        } catch (fout) {

            if (fout.name !== "AbortError") {

                alert(
                    fout.message ||
                    "De back-up is niet gelukt."
                );

            }

        } finally {

            kluisBackupMakenKnop.disabled = false;

        }

    }
);
// BACK-UP HERSTELLEN

const kluisBackupHerstellenKnop =
    document.getElementById("kluisBackupHerstellenKnop");

const kluisBackupBestand =
    document.getElementById("kluisBackupBestand");

kluisBackupHerstellenKnop.addEventListener(
    "click",
    () => {
        kluisBackupBestand.click();
    }
);

kluisBackupBestand.addEventListener(
    "change",
    async () => {

        const bestand =
            kluisBackupBestand.files[0];

        if (!bestand) {
            return;
        }

        try {

            kluisBackupHerstellenKnop.disabled = true;

            const resultaat =
                await kluisBackupHerstellen(bestand);

            if (resultaat) {

                alert(
                    "Je back-up is succesvol hersteld!"
                );

                await kluisLijstWeergeven();

            }

        } catch (fout) {

            alert(
                fout.message ||
                "Het herstellen is niet gelukt."
            );

        } finally {

            kluisBackupHerstellenKnop.disabled = false;

            kluisBackupBestand.value = "";

        }

    }
);

// ======================================
// GOOGLE WACHTWOORDEN IMPORTEREN
// ======================================

const googleWachtwoordenImporterenKnop =
    document.getElementById(
        "googleWachtwoordenImporterenKnop"
    );

const googleWachtwoordenBestand =
    document.getElementById(
        "googleWachtwoordenBestand"
    );

googleWachtwoordenImporterenKnop.addEventListener(
    "click",
    () => {
        googleWachtwoordenBestand.click();
    }
);

googleWachtwoordenBestand.addEventListener(
    "change",
    async () => {

        const bestand =
            googleWachtwoordenBestand.files[0];

        if (!bestand) {
            return;
        }

        try {

            googleWachtwoordenImporterenKnop.disabled = true;

            const resultaat =
                await googleWachtwoordenImporteren(bestand);

            alert(
                resultaat.opgeslagen +
                " wachtwoorden geïmporteerd.\n" +
                resultaat.overgeslagen +
                " regels overgeslagen."
            );

            await kluisLijstWeergeven();

        } catch (fout) {

            alert(
                fout.message ||
                "Het importeren is niet gelukt."
            );

        } finally {

            googleWachtwoordenImporterenKnop.disabled = false;

            googleWachtwoordenBestand.value = "";

        }

    }
);

});
