"""Cosa di un'uscita arriva a un rifugio, e cosa no (D198).

Un rifugio sta nel gruppo come membro in sola lettura (D197), e finora questo
voleva dire che leggeva **tutto il log**: la stessa risposta che riceve un
compagno di cordata. Ma un rifugio non e' un compagno di cordata. Gli serve
preparare i letti e sapere chi non e' tornato, e per quello bastano il nome di
chi arriva, quando, dove va e a che ora conta di rientrare.

Il filtro sta **qui e non nell'app** (S1). Nascondere un campo nella schermata
del rifugio non e' sicurezza: la stessa `GET` scritta a mano restituirebbe il
log intero, e "l'equipaggiamento del compagno non si vede" sarebbe una
promessa che nessuno puo' verificare. Qui invece si verifica leggendo un
elenco, e c'e' un test che chiede il log da rifugio e conta cosa torna.

**Sottrae e non riscrive.** Le operazioni escono con la loro sequenza, il loro
`op_id` e la loro impronta intatti: la catena di S4 deve continuare a tornare
sul telefono del rifugio come torna su quello di un compagno. Quel che cambia
e' che alcune righe non escono affatto, e che del piano esce un
sottoinsieme di campi.
"""

from __future__ import annotations

from dataclasses import replace

from .operations import Operation, OperationKind

#: I campi del piano che un rifugio puo' leggere (D198).
#:
#: Elenco **positivo**: quel che non e' nominato qui non esce. Al contrario —
#: un elenco di campi vietati — un campo nuovo aggiunto al piano fra sei mesi
#: uscirebbe da solo verso i rifugi, e nessuno se ne accorgerebbe finche' non
#: e' gia' successo.
#:
#: Cosa c'e' e perche':
#:
#: - la **data** e la sua forma, che dicono per quale notte prepararsi;
#: - la **finestra d'attacco**, che serve a D201 per contare l'affollamento;
#: - l'**ora di rientro**, da cui il rifugio calcola il ritardo per conto suo;
#: - su una finestra, **partenza e ritorno** (D233): li' le due date dicono
#:   fra quali giorni si sta e non a che ora si arriva, e sono esattamente le
#:   due cose che servono a preparare un letto. L'ora di ritorno e' anche
#:   quella da cui il rifugio calcola il ritardo, come `return_deadline` su
#:   una data certa;
#: - l'**obiettivo** e il **ripiego**, che sono cosa vanno a fare;
#: - **parete** e **disciplina**, che senza le prime due D201 non puo' contare
#:   niente — due "Cresta Segantini" su due montagne diverse non sono
#:   affollamento.
#:
#: Cosa non c'e', ed e' il punto: `requirements` — l'equipaggiamento imposto
#: (D142). Quello e' fra il capocordata e la sua cordata, e un dato che non
#: serve e' un dato che non si manda (S5).
#:
#: E **non c'e' la lista dei ripieghi** (`fallbacks`, D362b), che dalla v68
#: viaggia verso la cordata: al rifugio esce il **primo** e basta, dai campi
#: piatti qui sotto, perche' a preparare i letti serve dove si va — e la quarta
#: alternativa di una cordata non gli dice niente che non sappia gia'. **Che un
#: campo sia nel piano non e' una ragione per farlo uscire di qui**, ed e'
#: esattamente il caso che questo elenco positivo esiste per prendere: senza
#: toccare niente, `fallbacks` resta fuori da solo.
#:
#: E **non c'e' il luogo** (`target_place`, `fallback_place`, D218), che pure
#: viaggia verso la cordata: a un compagno dice in che valle si va, a un
#: rifugio non dice niente che non sappia gia' — sta li'. A contare
#: l'affollamento basta la parete, che c'e'. **Che un campo sia nel piano non
#: e' una ragione per farlo uscire di qui**: e' esattamente il caso che questo
#: elenco positivo esiste per prendere.
PLAN_FIELDS: frozenset[str] = frozenset(
    {
        "date_type",
        "date",
        "window_start",
        "window_end",
        "window_departure_at",
        "window_return_at",
        "attack_window_start",
        "attack_window_end",
        "return_deadline",
        "target",
        "fallback",
        "target_wall",
        "fallback_wall",
        "sport",
    }
)

#: Gli stati che un rifugio vede (D198).
#:
#: Prima di partire non c'e' niente da dire: un'uscita `planned` e'
#: un'intenzione, e il rifugio la vede gia' come prenotazione. Da `started` in
#: poi invece lo stato e' un fatto, e serve — un ospite che non torna e' il
#: caso per cui questo prodotto esiste (D7).
#:
#: `overdue` c'e' perche' e' l'ultimo stato (D158) e il rifugio deve poterlo
#: leggere; ma il ritardo se lo calcola comunque da solo dall'ora di rientro,
#: quindi non dipende da questa riga per accorgersene.
VISIBLE_STATUS: frozenset[str] = frozenset({"started", "returned", "overdue", "cancelled"})

#: I tipi di operazione che escono verso un rifugio.
#:
#: Fuori restano quelle della vita interna della cordata: chi e' stato
#: invitato, chi e' entrato, chi e' uscito, chi ha declinato. Un rifugio non
#: compone la cordata e non ha niente da farci — sapere che `@chiodo` ha detto
#: di no a `@ragno` non serve a preparare un letto.
VISIBLE_KINDS: frozenset[OperationKind] = frozenset(
    {
        OperationKind.activity_shared,
        OperationKind.plan_updated,
        OperationKind.activity_status_set,
        OperationKind.activity_revoked,
    }
)


def _filtered_plan(plan: object) -> dict[str, object]:
    """Il piano ridotto ai campi di [PLAN_FIELDS]."""
    if not isinstance(plan, dict):
        return {}
    return {key: value for key, value in plan.items() if key in PLAN_FIELDS}


def for_refuge(operations: list[Operation]) -> list[Operation]:
    """Lo stesso log, ridotto a quel che spetta a un rifugio (D198).

    Tre cose succedono, e nessuna inventa niente:

    1. le operazioni di composizione della cordata **non escono**;
    2. del piano escono solo i campi di [PLAN_FIELDS];
    3. uno stato prima di `started` non esce.

    Le sequenze restano quelle del server e diventano **rade**: il client legge
    `after=<ultima vista>`, quindi un buco non gli fa perdere niente. Fingere
    una numerazione densa vorrebbe dire riscrivere `seq`, e allora l'impronta
    non tornerebbe piu' — la catena e' li' apposta per accorgersi di una riga
    riscritta (S4), e questa lo sarebbe.
    """
    visible: list[Operation] = []

    for operation in operations:
        if operation.kind not in VISIBLE_KINDS:
            continue

        if operation.kind is OperationKind.activity_status_set:
            if str(operation.payload.get("status", "")) not in VISIBLE_STATUS:
                continue
            visible.append(operation)
            continue

        if operation.kind is OperationKind.activity_revoked:
            visible.append(operation)
            continue

        # `activity_shared` e `plan_updated`: il piano si pota, il resto del
        # payload no. `author_tag` resta — e' il nome con cui il rifugio sa chi
        # arriva, che D198 gli concede per primo.
        payload = dict(operation.payload)
        payload["plan"] = _filtered_plan(payload.get("plan"))
        visible.append(replace(operation, payload=payload))

    return visible
