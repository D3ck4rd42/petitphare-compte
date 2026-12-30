// La suppression du compte Petit Phare depuis une page web, sans app (ISA comptes-en-ligne : ISC-2).
// Le même parcours que l'app : un code reçu par e-mail ouvre une session neuve, puis le serveur efface
// le compte et toute famille dont c'est le seul parent (supprimer_mon_compte, ISC-1). Aucune donnée
// n'est gardée par la page. Le code n'est vérifié qu'au bouton rouge, et la suppression suit aussitôt :
// aucune session n'existe au serveur pendant que le parent hésite (revue D6, V12). Si la suppression
// tombe en panne, la session reste pour réessayer, et la page la ferme dès que le parcours s'arrête
// (revue D4, T4 et T11 ; revue D5, U7).

const GMAIL = new Set(["gmail.com", "googlemail.com"]);

/** La forme unique d'une adresse, comme dans les apps (module famille, email.ts) : un compte par boîte. */
export function normaliserEmail(saisie) {
  const email = saisie.trim().toLowerCase();
  const arobase = email.lastIndexOf("@");
  if (arobase < 1) return email;
  const local = email.slice(0, arobase);
  const domaine = email.slice(arobase + 1);
  if (!GMAIL.has(domaine)) return email;
  const sansEtiquette = local.split("+")[0] ?? "";
  const canonique = sansEtiquette.replaceAll(".", "");
  return canonique ? `${canonique}@gmail.com` : email;
}

/** L'adresse telle que la page la montre : la première lettre et le domaine, pour qu'on reconnaisse une faute de frappe. */
export function masquerEmail(saisie) {
  const email = saisie.trim();
  const arobase = email.lastIndexOf("@");
  if (arobase < 1) return email;
  return `${email[0]}•••${email.slice(arobase)}`;
}

/**
 * Le serveur refuse la suppression parce que la session n'est plus récente (supprimer_mon_compte : plus de
 * 10 minutes depuis la vérification du code, « session-ancienne »), ou parce que le jeton a expiré (401, au bout
 * d'une heure). Depuis la revue D6 (V12), cela n'arrive plus qu'en réessayant longtemps après une panne.
 * Ce n'est pas « rien à supprimer » : il faut un code neuf, puis la suppression peut se faire (revue D1, Q24).
 */
export class CodePerime extends Error {
  constructor() {
    super("Plus de 10 minutes ont passé depuis la vérification du code : il en faut un nouveau pour confirmer la suppression.");
    this.name = "CodePerime";
  }
}

/**
 * Le serveur refuse le code : il est faux, déjà utilisé, ou il a plus d'une heure (otp_expiry). GoTrue rend la même
 * réponse pour ces trois cas (otp_expired, « Token has expired or is invalid »), donc la page les dit ensemble.
 */
export class CodeRefuse extends Error {
  constructor() {
    super("Code refusé : il est faux, ou il a plus d'une heure. Vérifiez-le, ou demandez-en un nouveau.");
    this.name = "CodeRefuse";
  }
}

/**
 * Le serveur refuse pour de bon : ce compte n'est parent d'aucune famille (adresse de secours, ou rien à effacer).
 * Réessayer n'y changera rien, donc la page ferme la session que le code a ouverte (revue D4, T4).
 */
export class PasParent extends Error {
  constructor() {
    // Revue D3, S10 : la vérification du code vient de mettre à jour la dernière connexion (last_sign_in_at),
    // d'où part le délai de la purge. Le dire, plutôt que promettre une échéance que cette visite a repoussée.
    super("Ce compte n'est parent d'aucune famille : il n'y a pas de famille à supprimer. Une adresse sans famille est effacée d'elle-même 30 jours après sa dernière utilisation, et le code que vous venez de taper compte comme une utilisation. Pour l'effacer tout de suite, écrivez à contact@petitphare.fr.");
    this.name = "PasParent";
  }
}

/**
 * La page n'a plus ni code ni session : le parent a renoncé, l'onglet a été quitté puis rouvert, ou la page a fermé
 * la session gardée après une panne. Rien ne part au serveur : un jeton vide y recevrait 401, que la page prendrait
 * pour un code périmé, avec un e-mail de plus et un faux « plus de 10 minutes » (revue D5, U6 et U8).
 */
export class SessionFermee extends Error {
  constructor() {
    super("Rien n'a été supprimé. Redemandez un code pour continuer.");
    this.name = "SessionFermee";
  }
}

const RESEAU = "Connexion impossible : vérifiez le réseau, puis réessayez.";

/** Le corps JSON d'une réponse, ou null s'il est illisible : une lecture qui ne fait jamais échouer l'appelant. */
async function corpsDe(r) {
  try {
    return await r.json();
  } catch {
    return null;
  }
}

/** Le texte d'un refus de PostgREST (message, hint, details). */
async function texteDuRefus(r) {
  const o = await corpsDe(r);
  return [o?.message, o?.hint, o?.details].filter((x) => typeof x === "string").join(" ");
}

/**
 * Le 429 vient-il de l'intervalle minimal entre deux codes pour une MÊME adresse (max_frequency de GoTrue, une minute en
 * production) ? GoTrue le rend avec « For security purposes, you can only request this after N seconds » ; la limite
 * globale d'envoi dit « Email rate limit exceeded », la limite par adresse IP « Request rate limit reached ». Un corps
 * illisible n'est pas reconnu : la page dit alors « Trop de demandes », jamais un envoi qui n'est pas prouvé.
 */
async function limiteParAdresse(r) {
  const o = await corpsDe(r);
  return o?.error_code === "over_email_send_rate_limit" && typeof o?.msg === "string" && o.msg.includes("you can only request this after");
}

/** Un appel qui ne répond pas en 15 s est abandonné : la page dit alors « Connexion impossible » au lieu d'attendre sans fin. */
const DELAI_MS = 15_000;
const delai = (ms) => (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function" ? AbortSignal.timeout(ms) : undefined);

export function creerCompte({ url, anonKey, recuperer = globalThis.fetch.bind(globalThis) }) {
  /** Un appel au serveur ; `corps` absent fait un GET. Toute panne réseau devient le message RESEAU, en français. */
  const appel = async (chemin, corps, jeton = anonKey, options = {}) => {
    try {
      return await recuperer(`${url}${chemin}`, {
        method: corps === undefined ? "GET" : "POST",
        headers: { apikey: anonKey, Authorization: `Bearer ${jeton}`, "Content-Type": "application/json" },
        ...(corps === undefined ? {} : { body: JSON.stringify(corps) }),
        signal: delai(DELAI_MS),
        ...options,
      });
    } catch {
      // Une panne réseau lève un TypeError (« Failed to fetch », en anglais) : la page parle français.
      throw new Error(RESEAU);
    }
  };

  /**
   * Le compte de ce jeton a-t-il disparu du serveur ? GoTrue rend `user_not_found` (« User from sub claim in JWT does
   * not exist ») pour un jeton encore signé dont l'utilisateur est effacé. Toute autre réponse, panne comprise, dit non.
   */
  const compteEfface = async (jeton) => {
    try {
      const r = await appel("/auth/v1/user", undefined, jeton);
      if (r.ok) return false;
      return (await corpsDe(r))?.error_code === "user_not_found";
    } catch {
      return false;
    }
  };

  return {
    /**
     * Demande un code pour cette adresse, sans jamais créer de compte (create_user: false). La page ne dit pas si
     * l'adresse en a un : une adresse inconnue (400, 422) reçoit la même réponse qu'une adresse connue. L'API publique
     * de l'authentification, elle, le dit (200 contre 422) : la page ne protège que de qui passe par elle.
     * Le 429 de l'intervalle minimal entre deux codes ne touche que les adresses qui ont un compte : il est lu comme un
     * envoi réussi, le code de la demande précédente, parti il y a moins d'une minute, restant bon (revue D3, S9).
     * Seuls les autres excès de demandes (limite globale, par IP) et une panne du service (5xx) sont signalés : dire
     * « un code vient d'y être envoyé » quand rien n'est parti ferait attendre un e-mail qui n'arrivera pas (revue D2,
     * R14). Le message de panne est le même pour tout 5xx, sans rien de l'adresse. Limites assumées : pendant une
     * panne de l'envoi des e-mails, GoTrue rend 500 pour une adresse connue et 422 pour une inconnue ; si sa limite
     * globale d'envoi se compte après la recherche du compte, elle fait de même pendant qu'elle est atteinte.
     */
    async envoyerCode(saisie) {
      const r = await appel("/auth/v1/otp", { email: normaliserEmail(saisie), create_user: false });
      if (r.status === 429) {
        if (await limiteParAdresse(r)) return;
        throw new Error("Trop de demandes : réessayez dans une minute.");
      }
      if (r.status >= 500) throw new Error("Le service ne répond pas, aucun code n'est parti : réessayez dans quelques minutes, ou écrivez à contact@petitphare.fr.");
    },

    /**
     * Le code tapé ouvre une session neuve ; rien n'est rangé, la page la garde en mémoire. Rend le jeton d'accès
     * et le jeton de renouvellement : ce second ne sert qu'à FERMER la session si le jeton d'accès a dépassé son
     * heure (onglet gelé puis repris), car le serveur refuse de fermer une session sur un jeton expiré (revue D5, U7).
     * Seul un refus (4xx) est un code refusé ; trop d'essais (429) et une panne (5xx) se disent comme tels, et le
     * code est gardé pour réessayer (revue D6, V12).
     */
    async verifier(saisie, code) {
      const r = await appel("/auth/v1/verify", { type: "email", email: normaliserEmail(saisie), token: code.trim() });
      if (r.status === 429) throw new Error("Trop d'essais : réessayez dans quelques minutes.");
      if (r.status >= 500) throw new Error("Le service ne répond pas : réessayez dans quelques minutes, ou écrivez à contact@petitphare.fr.");
      if (!r.ok) throw new CodeRefuse();
      const o = await corpsDe(r);
      if (typeof o?.access_token !== "string" || !o.access_token) throw new CodeRefuse();
      return { jeton: o.access_token, renouvellement: typeof o.refresh_token === "string" ? o.refresh_token : "" };
    },

    /** Le compte de ce jeton a-t-il disparu du serveur ? Ne lève jamais : une panne dit non. */
    efface: (jeton) => compteEfface(jeton),

    /**
     * Efface le compte et sa famille. Rend le nombre de familles et d'appareils effacés. Une session trop ancienne
     * lève CodePerime ; elle est reconnue AVANT le refus « pas parent », car le serveur rend les deux en 403.
     *
     * Revue D4, T10 : si la réponse d'une suppression réussie s'est perdue en route, le second toucher reçoit « seul un
     * parent » (le compte n'est plus membre de rien), alors que tout est effacé. Avant de dire « pas parent », la page
     * demande donc au serveur si ce compte existe encore : effacé, c'est la fin du parcours ({ dejaEfface: true }).
     */
    async supprimer(jeton) {
      if (!jeton) throw new SessionFermee();
      const r = await appel("/rest/v1/rpc/supprimer_mon_compte", {}, jeton);
      if (r.ok) return r.json();
      const texte = await texteDuRefus(r);
      if (r.status === 401 || texte.includes("session-ancienne")) throw new CodePerime();
      if (r.status === 403) {
        if (await compteEfface(jeton)) return { dejaEfface: true };
        throw new PasParent();
      }
      throw new Error(`La suppression a échoué (${r.status}). Réessayez dans quelques minutes.`);
    },

    /**
     * Ferme au serveur la session de ce jeton, et elle seule (`scope=local` : les apps du parent restent connectées),
     * comme le module le fait pour une session qu'il n'utilise plus (revue D3, S6). Sans cela, la session ouverte par le
     * code garde l'adresse IP et le navigateur du visiteur jusqu'à l'effacement du compte (revue D4, T4 et T11).
     * `keepalive` laisse partir la requête quand l'onglet se ferme.
     *
     * Revue D5, U7 : le serveur refuse de fermer une session sur un jeton d'accès expiré (403 bad_jwt, au bout d'une
     * heure), et la session restait alors jusqu'à l'effacement du compte. Sur un refus (401, 403), la page renouvelle
     * le jeton avec `renouvellement`, puis ferme la session avec le jeton neuf : le renouvellement garde la même
     * session, sans en ouvrir d'autre. Tout autre échec est ignoré : une session déjà partie ou un réseau coupé n'ont
     * rien à fermer, ou rien qu'on puisse y faire. Ne lève jamais.
     */
    async fermer(session) {
      if (!session?.jeton) return;
      const sortir = (jeton) => appel("/auth/v1/logout?scope=local", {}, jeton, { keepalive: true });
      try {
        const r = await sortir(session.jeton);
        if (r.ok || (r.status !== 401 && r.status !== 403) || !session.renouvellement) return;
        const neuf = await appel("/auth/v1/token?grant_type=refresh_token", { refresh_token: session.renouvellement }, anonKey, { keepalive: true });
        if (!neuf.ok) return;
        const o = await corpsDe(neuf);
        if (typeof o?.access_token !== "string" || !o.access_token) return;
        await sortir(o.access_token);
      } catch {
        // Ignoré, voir ci-dessus.
      }
    },
  };
}

/** Une session gardée après une panne, la page la ferme d'elle-même au bout de 9 min 30 : avant que le serveur ne
 * la refuse pour la suppression (10 minutes, session_recente), et bien avant que son jeton n'expire (une heure). */
export const DUREE_SESSION_MS = 9.5 * 60_000;

/** Le code de l'e-mail : 6 chiffres (otp_length), jusqu'à 10 si le réglage du serveur change un jour. Les espaces
 * d'un code recopié (« 123 456 ») sont retirés. */
const FORME_DU_CODE = /^\d{6,10}$/;

const EXPIREE = "Le délai pour confirmer est passé : rien n'a été supprimé. Redemandez un code pour continuer.";
/** Ajouté à une panne de la suppression : la session gardée pour réessayer a une fin, annoncée (revue D6, V13). */
export const DELAI_APRES_PANNE = "Le bouton rouge marche sans nouveau code pendant 9 minutes après votre premier essai ; au-delà, la page vous ramènera à l'adresse.";
const REPRISE = "La page a été rouverte : rien n'a été supprimé. Redemandez un code pour continuer.";

/** Les minuteurs du navigateur ; `unref` évite qu'un minuteur en attente retienne un processus de test. */
const MINUTEUR = {
  poser: (faire, ms) => {
    const t = setTimeout(faire, ms);
    t?.unref?.();
    return t;
  },
  annuler: (t) => clearTimeout(t),
};

/**
 * Le parcours de la page, sans le DOM : chaque geste rend l'étape à montrer et son message.
 *
 * Revue D6, V12 : à l'étape 2, le code tapé reste en mémoire, sans appel au serveur ; le bouton rouge le vérifie,
 * puis supprime d'affilée. Un parent qui quitte le navigateur à l'étape 3, même tué ensuite par Android sans
 * pagehide, ne laisse donc aucune session au serveur. Un code refusé au bouton rouge ramène à l'étape 2.
 *
 * Une session trop ancienne à la confirmation renvoie un code neuf à la même adresse et ramène à l'étape du code ;
 * le parent a déjà confirmé, donc le code tapé finit la suppression aussitôt, sans repasser par le bouton rouge.
 *
 * La session ouverte par le code est fermée au serveur dès que le parcours s'arrête sans suppression : refus « pas
 * parent », session trop ancienne, « Changer d'adresse », « Ne rien supprimer », onglet quitté (revue D4, T4 et T11).
 * Elle reste ouverte après une panne (réseau, 5xx), pour que le parent puisse réessayer sans nouveau code (revue D2,
 * R13), et au plus tard 9 min 30 après la vérification, quand elle ne peut plus servir (revue D5, U7) : `quandExpire`
 * reçoit alors l'étape à montrer.
 *
 * Revue D5, U6 : les gestes passent un par un. « Ne rien supprimer » ou « Changer d'adresse » touché pendant une
 * suppression ou une vérification attend sa réponse ; une fois le compte effacé, tout geste rend l'écran de fin,
 * jamais « Rien n'a été supprimé ». `abandonner` (onglet quitté) ne fait pas la queue : la page s'en va.
 */
export function creerParcours(compte, { quandExpire = () => {}, minuteur = MINUTEUR } = {}) {
  let email = "";
  /** Le code tapé à l'étape 2, pas encore vérifié : il ne part qu'au bouton rouge (revue D6, V12). */
  let codeTape = "";
  /** La session ouverte par le code ({ jeton, renouvellement }), ou null. */
  let session = null;
  let finirApresCode = false;
  /** L'écran de fin, une fois le compte effacé : tout geste suivant le rend. */
  let finale = null;
  /** La file des gestes : chacun part quand le précédent a répondu. Ne rejette jamais. */
  let file = Promise.resolve();
  /** Combien de fois l'onglet a été quitté : une vérification partie avant ne doit pas rouvrir la page. */
  let abandons = 0;
  /** L'onglet a été quitté avec une session ouverte : au retour (cache arrière), l'étape 3 n'a plus de session. */
  let sessionPerdue = false;
  let minute = null;

  const enSerie = (geste) => {
    const p = file.then(geste);
    file = p.then(() => undefined, () => undefined);
    return p;
  };

  const arreterMinuteur = () => {
    if (minute === null) return;
    minuteur.annuler(minute);
    minute = null;
  };

  /** Oublie la session en mémoire et la ferme au serveur. Rend la promesse de la fermeture, qui ne lève jamais. */
  const lacher = () => {
    arreterMinuteur();
    const s = session;
    session = null;
    return compte.fermer(s);
  };

  /** À 9 min 30 : la session ne peut plus supprimer ; la page la ferme pendant que son jeton est encore bon. */
  const expirer = async (tenue) => {
    if (finale || session !== tenue) return;
    finirApresCode = false;
    // La session n'est gardée qu'après une panne. Si c'était une réponse perdue d'une suppression faite (revue D4,
    // T10), « rien n'a été supprimé » serait faux : le serveur est interrogé d'abord.
    if (await compte.efface(tenue.jeton)) {
      arreterMinuteur();
      session = null;
      finale = fin({ dejaEfface: true });
      quandExpire(finale);
      return;
    }
    if (finale || session !== tenue) return;
    const fermeture = lacher();
    quandExpire({ etape: "etape-email", message: EXPIREE });
    await fermeture;
  };

  const ouvrir = (s) => {
    arreterMinuteur();
    session = s;
    // Une suppression en vol passe d'abord : l'expiration attend sa réponse dans la file.
    minute = minuteur.poser(() => {
      minute = null;
      void enSerie(() => expirer(s));
    }, DUREE_SESSION_MS);
  };

  const fin = (r) => ({
    etape: "fin",
    message: r.dejaEfface === true
      ? "Votre compte a été effacé du serveur, avec votre famille si vous en étiez le seul parent."
      : r.familles > 0
        ? `Votre compte et votre famille ont été effacés du serveur${r.appareils ? `, avec ${r.appareils} appareil${r.appareils > 1 ? "s" : ""} relié${r.appareils > 1 ? "s" : ""}` : ""}.`
        : "Votre compte a été effacé. La famille reste à l'autre parent.",
  });

  const supprimer = async () => {
    if (!session) {
      finirApresCode = false;
      return { etape: "etape-email", message: new SessionFermee().message };
    }
    try {
      const r = await compte.supprimer(session.jeton);
      // Le compte est effacé, et sa session avec lui : il n'y a rien à fermer.
      arreterMinuteur();
      session = null;
      finirApresCode = false;
      finale = fin(r);
      return finale;
    } catch (x) {
      if (x instanceof PasParent) {
        await lacher();
        throw x;
      }
      // Une panne (réseau, 5xx) : la session reste, pour réessayer avec elle. Elle ne vit que 9 min 30 après le
      // premier toucher du rouge, et la page revient ensuite d'elle-même à l'adresse : le message le dit d'avance
      // (revue D6, V13 ; une limite de temps annoncée, WCAG 2.2.1).
      if (!(x instanceof CodePerime)) throw new Error(`${x instanceof Error ? x.message : String(x)} ${DELAI_APRES_PANNE}`);
      // Plus de 10 minutes : la session ne sert plus, elle est fermée (au-delà d'une heure, fermer() renouvelle
      // d'abord son jeton), puis un code neuf part à la même adresse.
      await lacher();
      finirApresCode = true;
      try {
        await compte.envoyerCode(email);
      } catch (envoi) {
        return { etape: "etape-code", finirSuppression: true, erreur: true, message: `Plus de 10 minutes ont passé depuis la vérification du code, et un nouveau code n'a pas pu partir. ${envoi instanceof Error ? envoi.message : String(envoi)} Touchez « Changer d'adresse ou renvoyer un code ».` };
      }
      return { etape: "etape-code", finirSuppression: true, message: `Plus de 10 minutes ont passé depuis la vérification du code. Un nouveau code vient d'être envoyé à ${masquerEmail(email)} : tapez-le pour finir la suppression.` };
    }
  };

  /**
   * Vérifie le code, puis supprime aussitôt (revue D6, V12). Un code refusé ramène à l'étape 2 ; une panne réseau
   * pendant la vérification garde le code, pour que le bouton rouge puisse réessayer.
   */
  const verifierPuisSupprimer = async (code) => {
    const depart = abandons;
    let s;
    try {
      s = await compte.verifier(email, code);
    } catch (x) {
      if (!(x instanceof CodeRefuse)) throw x;
      codeTape = "";
      return { etape: "etape-code", finirSuppression: finirApresCode, erreur: true, garderCode: true, message: x.message };
    }
    codeTape = "";
    ouvrir(s);
    // L'onglet a été quitté pendant la vérification : la session qu'elle vient d'ouvrir est fermée aussitôt.
    if (abandons !== depart) {
      finirApresCode = false;
      await lacher();
      return { etape: "etape-email", message: REPRISE };
    }
    return supprimer();
  };

  return {
    /** L'adresse visée, masquée, pour la montrer à l'étape du code. */
    adresseMasquee: () => masquerEmail(email),

    adresse: (saisie) => enSerie(async () => {
      if (finale) return finale;
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(saisie.trim())) throw new Error("Cette adresse ne semble pas complète.");
      // Une autre adresse que celle du code périmé : autre compte, donc le bouton rouge redevient nécessaire.
      if (normaliserEmail(saisie) !== normaliserEmail(email)) finirApresCode = false;
      email = saisie;
      codeTape = "";
      sessionPerdue = false;
      await lacher();
      await compte.envoyerCode(email);
      return { etape: "etape-code", finirSuppression: finirApresCode };
    }),

    code: (saisie) => enSerie(async () => {
      if (finale) return finale;
      // Le code renvoyé a déjà ouvert une session, puis la suppression a échoué (panne, réseau) : réessayer avec cette
      // session. Revérifier le code, déjà consommé par le serveur, ferait dire « Code refusé » (revue D2, R13).
      if (finirApresCode && session) return supprimer();
      const code = saisie.replace(/\s+/g, "");
      if (!FORME_DU_CODE.test(code)) throw new Error("Le code de l'e-mail fait 6 chiffres : vérifiez-le.");
      // Un code tapé de nouveau à l'étape du code remplace la session précédente : celle-ci est fermée d'abord.
      await lacher();
      // Le parent a déjà touché le bouton rouge (session trop ancienne) : ce code finit la suppression.
      if (finirApresCode) return verifierPuisSupprimer(code);
      codeTape = code;
      return { etape: "etape-confirmation" };
    }),

    confirmer: () => enSerie(async () => {
      if (finale) return finale;
      if (!session && codeTape) return verifierPuisSupprimer(codeTape);
      return supprimer();
    }),

    /** Retour à l'adresse : un code mal adressé ou expiré se redemande ; une autre adresse repart de zéro. La fermeture
     * de la session part en arrière-plan. */
    retour: () => enSerie(async () => {
      if (finale) return finale;
      codeTape = "";
      void lacher();
      return { etape: "etape-email" };
    }),

    /** « Ne rien supprimer », à l'étape de confirmation : la session est fermée, rien n'est effacé (revue D4, T11). */
    renoncer: () => enSerie(async () => {
      if (finale) return finale;
      finirApresCode = false;
      codeTape = "";
      await lacher();
      return { etape: "etape-email", message: "Rien n'a été supprimé." };
    }),

    /**
     * L'onglet se ferme ou quitte la page (pagehide) : la session tenue en mémoire, s'il y en a une, est fermée. Effort
     * sans garantie : la requête porte un en-tête Authorization, donc une requête CORS préalable, que tous les
     * navigateurs n'envoient pas pendant une fermeture. Depuis la revue D6 (V12), une session n'existe plus qu'entre
     * le bouton rouge et la réponse de la suppression, ou après une panne de celle-ci : c'est le seul cas où un onglet
     * tué sans pagehide laisse une session au serveur. Un code tapé mais pas encore vérifié n'a rien ouvert au
     * serveur, mais il est oublié aussi : sur un ordinateur partagé, la personne suivante qui ferait « Retour » ne
     * doit pas retrouver un bouton rouge qui supprime encore (revue D5, U8).
     */
    abandonner() {
      abandons++;
      if (session || codeTape) sessionPerdue = true;
      codeTape = "";
      void lacher();
    },

    /**
     * La page revient du cache arrière (pageshow persisted) : l'étape à montrer, ou null si rien n'a changé. Un code
     * ou une session oubliés par `abandonner` ramènent à l'adresse ; un compte déjà effacé garde l'écran de fin
     * (revue D5, U8).
     */
    reprendre() {
      if (finale) return finale;
      if (!sessionPerdue) return null;
      sessionPerdue = false;
      finirApresCode = false;
      return { etape: "etape-email", message: REPRISE };
    },
  };
}
