// ======================================
// WACHTWOORDEN GENERATOR
// SERVICE WORKER
// ======================================

const CACHE_NAME = "wachtwoorden-v10";

const APP_BESTANDEN = [
    "./",
    "./index.html",
    "./style.css",
    "./script.js",
    "./kluis.js",
    "./manifest.json",
    "./wachtwoorden-icon-192x192.png",
    "./wachtwoorden-icon-512x512.png"
];


// ======================================
// INSTALL
// ======================================

self.addEventListener("install", (event) => {

    event.waitUntil(

        caches.open(CACHE_NAME)
            .then((cache) => {

                return cache.addAll(APP_BESTANDEN);

            })

    );

    self.skipWaiting();

});


// ======================================
// ACTIVATE
// ======================================

self.addEventListener("activate", (event) => {

    event.waitUntil(

        caches.keys()
            .then((cacheNamen) => {

                return Promise.all(

                    cacheNamen
                        .filter(
                            (cacheNaam) =>
                                cacheNaam !== CACHE_NAME
                        )
                        .map(
                            (cacheNaam) =>
                                caches.delete(cacheNaam)
                        )

                );

            })
            .then(() => {

                return self.clients.claim();

            })

    );

});


// ======================================
// FETCH
// ======================================

self.addEventListener("fetch", (event) => {

    // Alleen normale web requests verwerken.
    // Hiermee voorkomen we bijvoorbeeld problemen
    // met chrome-extension requests.

    if (
        event.request.method !== "GET" ||
        !event.request.url.startsWith("http")
    ) {
        return;
    }


    event.respondWith(

        caches.match(event.request)
            .then((response) => {

                if (response) {

                    return response;

                }

                return fetch(event.request);

            })

    );

});

