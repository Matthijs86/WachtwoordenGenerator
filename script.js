// ======================================
// WACHTWOORDEN GENERATOR
// SCRIPT
// ======================================


// ======================================
// INSTELLINGEN
// ======================================

const MIN_LENGTE = 8;
const MAX_LENGTE = 32;


// ======================================
// TEKENS
// ======================================

const HOOFDLETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

const KLEINE_LETTERS = "abcdefghijklmnopqrstuvwxyz";

const CIJFERS = "0123456789";

const SYMBOLEN = "!@#$%^&*()-_=+[]{};:,.?";


// ======================================
// ELEMENTEN
// ======================================

const lengteSlider =
    document.getElementById("lengteSlider");

const lengteDisplay =
    document.getElementById("lengteDisplay");

const hoofdletters =
    document.getElementById("hoofdletters");

const kleineLetters =
    document.getElementById("kleineLetters");

const cijfers =
    document.getElementById("cijfers");

const symbolen =
    document.getElementById("symbolen");

const generateKnop =
    document.getElementById("generateKnop");

const wachtwoordDisplay =
    document.getElementById("wachtwoordDisplay");

const copyKnop =
    document.getElementById("copyKnop");

const copyMelding =
    document.getElementById("copyMelding");


// ======================================
// HUIDIG WACHTWOORD
// ======================================

let huidigWachtwoord = "";


// ======================================
// START
// ======================================

document.addEventListener(
    "DOMContentLoaded",
    () => {

        lengteDisplayBijwerken();

        generateKnop.addEventListener(
            "click",
            wachtwoordGenereren
        );

        copyKnop.addEventListener(
            "click",
            wachtwoordKopieren
        );

        lengteSlider.addEventListener(
            "input",
            lengteDisplayBijwerken
        );

    }
);


// ======================================
// LENGTE DISPLAY
// ======================================

function lengteDisplayBijwerken() {

    const lengte =
        Number(lengteSlider.value);

    lengteDisplay.textContent =
        `Lengte: ${lengte}`;

}


// ======================================
// WACHTWOORD GENEREREN
// ======================================

function wachtwoordGenereren() {

    const lengte =
        Number(lengteSlider.value);


    let beschikbareTekens = "";

    const gekozenSets = [];


    // Hoofdletters

    if (hoofdletters.checked) {

        beschikbareTekens += HOOFDLETTERS;

        gekozenSets.push(HOOFDLETTERS);

    }


    // Kleine letters

    if (kleineLetters.checked) {

        beschikbareTekens += KLEINE_LETTERS;

        gekozenSets.push(KLEINE_LETTERS);

    }


    // Cijfers

    if (cijfers.checked) {

        beschikbareTekens += CIJFERS;

        gekozenSets.push(CIJFERS);

    }


    // Symbolen

    if (symbolen.checked) {

        beschikbareTekens += SYMBOLEN;

        gekozenSets.push(SYMBOLEN);

    }


    // Minimaal één optie verplicht

    if (gekozenSets.length === 0) {

        alert(
            "Kies minimaal één type teken."
        );

        return;

    }


    let wachtwoord = "";


    // ==================================
    // ZEKERHEID:
    // MINIMAAL ÉÉN TEKEN UIT ELKE
    // GEKOZEN CATEGORIE
    // ==================================

    for (const tekenset of gekozenSets) {

        wachtwoord +=
            willekeurigTeken(tekenset);

    }


    // ==================================
    // REST VAN HET WACHTWOORD
    // ==================================

    while (wachtwoord.length < lengte) {

        wachtwoord +=
            willekeurigTeken(
                beschikbareTekens
            );

    }


    // ==================================
    // WACHTWOORD SCHUDDEN
    // ==================================

    wachtwoord =
        wachtwoordSchudden(wachtwoord);


    huidigWachtwoord =
        wachtwoord;


    wachtwoordDisplay.textContent =
        wachtwoord;


    copyMelding.textContent = "";

}


// ======================================
// WILLEKEURIG TEKEN
// ======================================

function willekeurigTeken(tekens) {

    const randomArray =
        new Uint32Array(1);

    crypto.getRandomValues(randomArray);


    const index =
        randomArray[0] % tekens.length;


    return tekens[index];

}


// ======================================
// WACHTWOORD SCHUDDEN
// ======================================

function wachtwoordSchudden(wachtwoord) {

    const tekens =
        wachtwoord.split("");


    for (
        let i = tekens.length - 1;
        i > 0;
        i--
    ) {

        const randomArray =
            new Uint32Array(1);

        crypto.getRandomValues(
            randomArray
        );


        const j =
            randomArray[0] % (i + 1);


        [
            tekens[i],
            tekens[j]
        ] = [
            tekens[j],
            tekens[i]
        ];

    }


    return tekens.join("");

}


// ======================================
// KOPIËREN
// ======================================

async function wachtwoordKopieren() {

    if (!huidigWachtwoord) {

        copyMelding.textContent =
            "Genereer eerst een wachtwoord.";

        return;

    }


    try {

        await navigator.clipboard.writeText(
            huidigWachtwoord
        );


        copyMelding.textContent =
            "✓ COPIED!";


        setTimeout(
            () => {

                copyMelding.textContent =
                    "";

            },
            2000
        );


    } catch (error) {

        copyMelding.textContent =
            "Kopiëren is niet gelukt.";

    }

}

