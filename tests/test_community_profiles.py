"""Il profilo Community sul server (D222, ADR 0005).

**E' l'eccezione piu' larga a ADR 0002 di tutto il prodotto**: ogni altra cosa
su questo server ha una scadenza, questa resta finche' uno resta iscritto. ADR
0005 dice a quale condizione e' accettabile — *che uscendo non resti niente, e
che sia verificato da un test, non promesso* — e quel test e'
`TestLeavingLeavesNothing`. Se un giorno fallisse, l'eccezione non sarebbe piu'
accettabile: non e' un test di regressione fra gli altri.

Gli altri due gruppi difendono le due regole che ADR 0005 chiama per nome:
il **contatto non esce da nessuna ricerca** (§3, R16) e il **blocco si applica
sul server** (§4, D46, S1).
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from four_monkeys_api.store import CommunityPhoto, CommunityProfile, CommunitySkill, Store

NOW = datetime(2026, 8, 14, 10, 0, tzinfo=UTC)


@pytest.fixture
def store() -> Store:
    created = Store()
    yield created
    created.close()


def register(store: Store, tag: str) -> str:
    """Un utente vero: il profilo Community ha una FK verso `users`."""
    user = store.create_user(
        user_id=f"id-{tag}",
        email=f"{tag}@example.invalid",
        user_tag=tag,
        now=NOW,
    )
    return user.user_id


def profile_of(
    user_id: str,
    *,
    city: str = "Lecco",
    level: str = "equipaggiato",
    rating: float | None = None,
    rating_count: int = 0,
) -> CommunityProfile:
    return CommunityProfile(
        user_id=user_id,
        gender="female",
        birth_year=1995,
        city=city,
        bio="Vado in Grignetta ogni domenica.",
        wall_profiles="vertical,overhang",
        hold_types="crimp",
        rock_types="limestone",
        trad_capable=True,
        equipment_levels={"climbing": level},
        rating=rating,
        rating_count=rating_count,
        contact_channel="telegram",
        contact_value="@ragno",
        joined_at=NOW,
    )


class TestLeavingLeavesNothing:
    """R26: **la condizione a cui l'eccezione ad ADR 0002 e' accettabile**.

    Si legge dalle **tabelle**, non dagli endpoint. Chiedere all'API «lo vedi
    ancora?» proverebbe solo che una `SELECT` filtra: quel che serve sapere e'
    che la riga **non c'e' piu'**, e le due cose si distinguono solo guardando
    il database.
    """

    def test_the_profile_is_gone(self, store: Store) -> None:
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno))
        assert store.community_profile(ragno) is not None

        store.forget_community_member(ragno)

        assert store.community_profile(ragno) is None
        with store._read() as db:
            rows = db.execute(
                "SELECT COUNT(*) AS n FROM community_profiles WHERE user_id = ?",
                (ragno,),
            ).fetchone()
        assert rows["n"] == 0

    def test_blocks_go_in_both_directions(self, store: Store) -> None:
        """Anche i blocchi **subiti**, e non solo quelli emessi.

        «X ha bloccato Y» e' un dato su Y quanto su X: lasciarlo vorrebbe dire
        che di chi e' uscito resta una riga che lo nomina.
        """
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))
        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)
        store.block(blocker_id=chiodo, blocked_id=ragno, now=NOW)

        store.forget_community_member(ragno)

        with store._read() as db:
            remaining = db.execute(
                "SELECT COUNT(*) AS n FROM community_blocks WHERE blocker_id = ? OR blocked_id = ?",
                (ragno, ragno),
            ).fetchone()
        assert remaining["n"] == 0

    def test_no_community_table_keeps_a_row_about_them(self, store: Store) -> None:
        """**Nessuna tabella `community_*`**, non solo quelle che conosco oggi.

        Gli altri test di questa classe nominano le tabelle una per una, e per
        questo scadono: il giorno che ne nasce una nuova restano verdi mentre
        la condizione di R26 e' gia' decaduta. Questo le **cerca**, quindi una
        tabella aggiunta e dimenticata in `forget_community_member` lo fa
        fallire — che e' il posto giusto in cui accorgersene.
        """
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        terzo = register(store, "terzo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))
        store.publish_community_profile(profile_of(terzo))
        # Una riga per tabella e **in tutti e due i versi**, o il test passa
        # perche' non c'era niente da cancellare invece che perche' e' stato
        # cancellato. Il blocco sta fra `ragno` e `terzo` e i like fra `ragno`
        # e `chiodo`: bloccare le stesse due persone impedirebbe i loro like.
        store.block(blocker_id=terzo, blocked_id=ragno, now=NOW)
        store.block(blocker_id=ragno, blocked_id=terzo, now=NOW)
        store.like(liker_id=ragno, liked_id=chiodo, now=NOW)
        store.like(liker_id=chiodo, liked_id=ragno, now=NOW)
        # Le capacita' di **due** persone, per la stessa ragione: cancellare
        # tutta la tabella passerebbe un test che ne pianta una sola.
        store.publish_community_profile(
            replace(profile_of(ragno), skills=(CommunitySkill(sport="climbing", limit_grade="7a"),))
        )
        store.publish_community_profile(
            replace(profile_of(chiodo), skills=(CommunitySkill(sport="skialp", start_year=2019),))
        )
        # **Una pubblica e una cifrata a testa**: cancellare solo un regime
        # passerebbe un test che ne pianta uno solo.
        for who in (ragno, chiodo):
            store.publish_community_photos(
                who,
                (
                    CommunityPhoto(position=1, blob=b"pubblica"),
                    CommunityPhoto(position=2, blob=b"cifrata", nonce=b"n", mac=b"m"),
                ),
            )

        with store._read() as db:
            for table in ("community_blocks", "community_likes", "community_skills"):
                planted = db.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()
                assert planted["n"] == 2, f"{table}: niente da cancellare, il test non prova nulla"
            photos = db.execute("SELECT COUNT(*) AS n FROM community_photos").fetchone()
            assert photos["n"] == 4, "community_photos: niente da cancellare"

        store.forget_community_member(ragno)

        with store._read() as db:
            tables = [
                row["name"]
                for row in db.execute(
                    "SELECT name FROM sqlite_master"
                    " WHERE type = 'table' AND name LIKE 'community_%'"
                )
            ]
            leftovers = {}
            for table in tables:
                columns = [row["name"] for row in db.execute(f"PRAGMA table_info({table})")]
                mentions = [c for c in columns if c.endswith("_id")]
                assert mentions, f"{table} non nomina nessuno: e' un caso da guardare a mano"
                where = " OR ".join(f"{c} = ?" for c in mentions)
                found = db.execute(
                    f"SELECT COUNT(*) AS n FROM {table} WHERE {where}",
                    tuple(ragno for _ in mentions),
                ).fetchone()
                if found["n"]:
                    leftovers[table] = found["n"]

        assert leftovers == {}

    def test_the_account_survives(self, store: Store) -> None:
        """Uscire dalla Community non e' cancellare l'account.

        La riga in `users` resta: e' l'identita' con cui si viene invitati in
        cordata (D145), che con la Community non c'entra. Toglierla qui
        farebbe sparire una persona dalle uscite a cui partecipa.
        """
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno))

        store.forget_community_member(ragno)

        assert store.user_by_id(ragno) is not None

    def test_coming_back_is_not_an_error(self, store: Store) -> None:
        """Chi rientra riscrive la propria riga, non ne trova una vecchia."""
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno, city="Lecco"))
        store.forget_community_member(ragno)

        store.publish_community_profile(profile_of(ragno, city="Milano"))

        again = store.community_profile(ragno)
        assert again is not None
        assert again.city == "Milano"


class TestTheArchiveDoesNotLeaveInOneCall:
    """B2: sfogliare si', scaricare tutti gli iscritti no (D635)."""

    def test_a_day_shows_at_most_the_cap_and_always_the_same(
        self, store: Store, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("four_monkeys_api.store.CARDS_PER_DAY", 2)
        reader = register(store, "lettore")
        store.publish_community_profile(profile_of(reader))
        for tag in ("ragno", "chiodo", "nut", "friend"):
            store.publish_community_profile(profile_of(register(store, tag)))

        first = [card.user_id for card in store.community_cards(reader, now=NOW)]
        again = [card.user_id for card in store.community_cards(reader, now=NOW)]

        assert len(first) == 2
        # **Richiamare non da' altre carte**: e' il tetto, non un consiglio.
        assert again == first

    def test_another_day_gives_other_cards(
        self, store: Store, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("four_monkeys_api.store.CARDS_PER_DAY", 2)
        reader = register(store, "lettore")
        store.publish_community_profile(profile_of(reader))
        for index in range(12):
            store.publish_community_profile(profile_of(register(store, f"utente{index}")))

        seen = {
            card.user_id
            for day in range(1, 8)
            for card in store.community_cards(reader, now=NOW.replace(day=day))
        }

        assert len(seen) > 2


class TestTheContactDoesNotLeak:
    """R16: il contatto sale, ma **non esce da nessuna ricerca** (D42, §3)."""

    def test_cards_carry_no_contact(self, store: Store) -> None:
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))

        cards = store.community_cards(reader_id=chiodo)

        assert [card.user_id for card in cards] == [ragno]
        # **Vuoto, non nascosto**: quel che non deve uscire non viene letto.
        assert cards[0].contact_channel == ""
        assert cards[0].contact_value == ""
        # E il resto della carta c'e': sottrarre troppo e' un difetto quanto
        # sottrarre troppo poco — senza citta' e livello non si sceglie nessuno.
        assert cards[0].city == "Lecco"
        assert cards[0].equipment_levels == {"climbing": "equipaggiato"}

    def test_without_a_match_there_is_no_contact(self, store: Store) -> None:
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))

        assert store.contact_for_match(reader_id=chiodo, subject_id=ragno) is None

    def test_one_like_is_not_enough(self, store: Store) -> None:
        """Un like solo non apre niente: **il match e' reciproco** (D40)."""
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))

        assert store.like(liker_id=chiodo, liked_id=ragno, now=NOW) is False

        assert store.contact_for_match(reader_id=chiodo, subject_id=ragno) is None

    def test_with_a_match_it_finally_comes_out(self, store: Store) -> None:
        """**Il verso positivo**, e senza questo tutto il resto e' inutile.

        Un contatto che non esce mai supererebbe ogni altro test di questa
        classe: sono scritti per impedire che esca a chi non deve, e sarebbero
        tutti verdi anche se non uscisse a nessuno.
        """
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))

        store.like(liker_id=chiodo, liked_id=ragno, now=NOW)
        assert store.like(liker_id=ragno, liked_id=chiodo, now=NOW) is True

        assert store.contact_for_match(reader_id=chiodo, subject_id=ragno) == (
            "telegram",
            "@ragno",
        )
        # **Nei due versi**: il match non ha un verso, e chi ha messo like per
        # primo non ha meno diritto dell'altro.
        assert store.contact_for_match(reader_id=ragno, subject_id=chiodo) is not None

    def test_taking_the_like_back_closes_the_contact(self, store: Store) -> None:
        """Un consenso che non si puo' revocare non e' un consenso.

        E si chiude **per tutti e due**, non solo per chi ha ritirato: il match
        e' la condizione «esistono i due like», e ne resta uno.
        """
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))
        store.like(liker_id=chiodo, liked_id=ragno, now=NOW)
        store.like(liker_id=ragno, liked_id=chiodo, now=NOW)

        store.unlike(liker_id=ragno, liked_id=chiodo)

        assert store.contact_for_match(reader_id=chiodo, subject_id=ragno) is None
        assert store.contact_for_match(reader_id=ragno, subject_id=chiodo) is None

    def test_blocking_after_a_match_closes_it_too(self, store: Store) -> None:
        """Bloccare dopo un match deve chiudere anche il contatto.

        Sarebbe **meta' blocco**: chi blocca sparisce dalle carte ma resta
        raggiungibile sul telefono di chi ha bloccato.
        """
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))
        store.like(liker_id=chiodo, liked_id=ragno, now=NOW)
        store.like(liker_id=ragno, liked_id=chiodo, now=NOW)

        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)

        assert store.contact_for_match(reader_id=chiodo, subject_id=ragno) is None
        assert store.matches_of(chiodo) == []

    def test_a_like_towards_someone_who_blocked_you_does_not_stick(self, store: Store) -> None:
        """E chi lo mette non lo scopre: risposta identica al vuoto (D46)."""
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))
        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)
        store.like(liker_id=ragno, liked_id=chiodo, now=NOW)

        assert store.like(liker_id=chiodo, liked_id=ragno, now=NOW) is False
        assert store.matched(ragno, chiodo) is False

    def test_not_even_on_your_own_profile(self, store: Store) -> None:
        """Il proprio contatto si legge dal proprio telefono, non da qui."""
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno))

        assert store.contact_for_match(reader_id=ragno, subject_id=ragno) is None


class TestTheBlockIsServerSide:
    """D46, §4: filtrarlo sul device sarebbe nascondere un pulsante (S1)."""

    def test_you_do_not_see_who_you_blocked(self, store: Store) -> None:
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))

        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)

        assert store.community_cards(reader_id=ragno) == []

    def test_nor_does_who_blocked_you_show_up(self, store: Store) -> None:
        """**Nei due versi.** Chi ti ha bloccato non ti mostra la sua carta:
        altrimenti bloccare qualcuno lo si scoprirebbe smettendo di comparirgli,
        e chi blocca continuerebbe a essere sfogliato da chi ha bloccato."""
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_profile(profile_of(chiodo))

        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)

        assert store.community_cards(reader_id=chiodo) == []

    def test_you_do_not_browse_yourself(self, store: Store) -> None:
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno))

        assert store.community_cards(reader_id=ragno) == []

    def test_blocking_twice_is_the_same_row(self, store: Store) -> None:
        """Rifarlo non fa danno: e' la stessa riga riscritta."""
        ragno = register(store, "ragno")
        chiodo = register(store, "chiodo")
        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)
        store.block(blocker_id=ragno, blocked_id=chiodo, now=NOW)

        with store._read() as db:
            count = db.execute("SELECT COUNT(*) AS n FROM community_blocks").fetchone()
        assert count["n"] == 1


class TestWhatDoesNotGoUp:
    """L'elenco chiuso di §1, letto **dalle colonne** e non dalle intenzioni.

    E' lo stesso metodo con cui D213 sorveglia `crowding_plans`: un test che
    legge `PRAGMA table_info` e fallisce se compare una colonna nuova. Un campo
    aggiunto qui per inerzia — l'inventario «tanto serve al match», la
    posizione «tanto e' solo la citta'» — fa fallire questo test, che e' il
    posto giusto in cui accorgersene.
    """

    def test_the_columns_are_a_closed_list(self, store: Store) -> None:
        with store._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(community_profiles)")}

        assert columns == {
            "user_id",
            "gender",
            "birth_year",
            "city",
            "bio",
            "wall_profiles",
            "hold_types",
            "rock_types",
            "trad_capable",
            "equipment_level",
            # La media delle uscite e il suo conteggio (D242). Sono **due
            # numeri, non i voti**: nessuna riga qui dice chi ha valutato chi,
            # ne' con chi si e' stati in cordata — che e' il registro che D237
            # tiene fuori da questo server.
            "rating",
            "rating_count",
            "contact_channel",
            "contact_value",
            "joined_at",
            # La pubblica P-256 del telefono (D633): serve a cifrare le chiavi
            # delle riservate per questa persona, e non dice niente di lei.
            "public_key",
            # Lo stile grafico della carta (D643g, D646): un id pubblicato.
            "style",
            # Le medaglie dichiarate (D688): id sull'elenco chiuso, **nessuna
            # uscita** dietro — dove e quando restano sul telefono (D237).
            "medals",
        }

    def test_the_community_has_no_noticeboard(self, store: Store) -> None:
        """D237: si cercano **persone, non uscite**.

        Non si legge dalle colonne ma dalle **tabelle**, perche' una bacheca
        non sarebbe un campo in piu': sarebbe una tabella nuova, e nessuno dei
        test sull'elenco chiuso se ne accorgerebbe.

        Della Community il server tiene due tabelle — chi c'e' e chi ha
        bloccato chi — e **nessuna riga che parli di un'uscita**. Una proposta
        firmata («domenica in Grignetta, cerco un secondo») sarebbe il registro
        di chi va dove e quando che `crowding_plans` evita restando senza
        autore: qui entrerebbe dalla porta principale, col nome attaccato.
        """
        with store._read() as db:
            tables = {
                row["name"]
                for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }

        assert {name for name in tables if name.startswith("community_")} == {
            "community_profiles",
            "community_blocks",
            "community_likes",
            # Il tetto dei like (D752): **quando**, mai a chi, e per un giorno.
            "community_like_log",
            # L'avviso «la mia carta e' cambiata» (D578): una riga per coppia,
            # **solo in transito**, senza data di uscita ne' luogo.
            "community_card_refreshes",
            # «Mi interessi di nuovo» (D583): stessa natura, una riga per
            # coppia, **solo il tag**, in transito.
            "community_rematch_requests",
            # Le capacita' dichiarate (D58): **dicono cosa uno sa fare, non
            # dove va**. Non sono una bacheca — nessuna riga qui nomina
            # un'uscita, un giorno o un posto — e per questo non riaprono D237.
            "community_skills",
            # Le foto (ADR 0007). Nemmeno queste sono una bacheca: dicono che
            # faccia ha una persona, non dove sara' domenica.
            "community_photos",
            # Le chiavi delle riservate cifrate per un destinatario (D633):
            # byte che il server non apre, in transito fino alla consegna.
            "community_photo_keys",
            # Le segnalazioni (D408). **Nemmeno queste sono una bacheca**:
            # dicono che qualcuno ha trovato inadatta una foto o una bio, e
            # nessuna colonna nomina un'uscita, un giorno o un posto. Sono
            # l'unica tabella della Community che **lega due persone per un
            # giudizio** invece che per un like o un blocco — e per questo non
            # esce mai verso l'app (D408).
            "community_reports",
            # Le rimozioni di un Moderator (D407). **Dicono cosa e' stato
            # tolto da una carta, non dove va chi la ha**: `what` vale `photo`
            # o `bio`, e nessuna colonna qui nomina un giorno o un posto.
            "community_takedowns",
            # Le sospensioni (D397). **Nemmeno questa nomina un'uscita**: dice
            # che a qualcuno la Community e' chiusa e perche' — un fatto sulla
            # persona, non su dove va. Sta in una tabella sua e non in
            # `community_profiles` perche' uscire cancella quel profilo (R26),
            # e una sospensione appesa li' se ne andrebbe uscendo.
            "community_suspensions",
        }

    def test_the_reserved_photos_never_leave_the_public_read(self, store: Store) -> None:
        """ADR 0007: **il punto delicato e' il confine, non il cifrario.**

        Il guasto da rendere impossibile non e' che AES-GCM ceda: e' che una
        foto riservata esca dalla parte pubblica. `public_photo` **nomina
        `position = 1`**, quindi non puo' nemmeno vedere le altre — e questo
        test cade se qualcuno la riscrive leggendo tutto e filtrando dopo.
        """
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_photos(
            ragno,
            (
                CommunityPhoto(position=1, blob=b"la-faccia"),
                CommunityPhoto(position=2, blob=b"riservata-1", nonce=b"n1", mac=b"m1"),
                CommunityPhoto(position=3, blob=b"riservata-2", nonce=b"n2", mac=b"m2"),
            ),
        )

        public = store.public_photo(ragno)

        assert public is not None
        assert public.position == 1
        assert public.blob == b"la-faccia"
        # E **niente delle altre**: nessun byte, nessun conteggio, niente da cui
        # dedurre che esistano.
        assert public.nonce is None
        assert public.mac is None

    def test_the_match_delivery_carries_them_all(self, store: Store) -> None:
        """Dopo il match escono tutte, ed e' l'unica lettura che le porta."""
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_photos(
            ragno,
            (
                CommunityPhoto(position=1, blob=b"la-faccia"),
                CommunityPhoto(position=2, blob=b"riservata", nonce=b"n", mac=b"m"),
            ),
        )

        delivered = store.photos_for_match(ragno)

        assert [p.position for p in delivered] == [1, 2]
        # La cifrata resta cifrata: il server la ridà com'e'.
        assert delivered[1].blob == b"riservata"
        assert delivered[1].nonce == b"n"

    def test_republishing_drops_what_is_no_longer_there(self, store: Store) -> None:
        """Chi toglie una foto se la vede sparire anche di qui."""
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno))
        store.publish_community_photos(
            ragno,
            (
                CommunityPhoto(position=1, blob=b"prima"),
                CommunityPhoto(position=2, blob=b"seconda", nonce=b"n", mac=b"m"),
            ),
        )

        store.publish_community_photos(ragno, (CommunityPhoto(position=1, blob=b"prima"),))

        assert [p.position for p in store.photos_for_match(ragno)] == [1]

    def test_the_photos_are_not_columns_of_the_profile(self, store: Store) -> None:
        """ADR 0007: le foto stanno in una **tabella loro**, non qui.

        Prima questo test diceva «niente foto, e non e' una dimenticanza»
        (§5, R14). Le foto ora ci sono, ma il controllo **resta e cambia
        ragione**: infilarle nel profilo vorrebbe dire che ogni lettura del
        profilo se le porta dietro, e la separazione fra la pubblica e le
        riservate — che e' il punto delicato di ADR 0007 — dipenderebbe da chi
        ricorda di non selezionarle.

        In `community_photos` invece **la lettura pubblica nomina `position =
        1`** e le altre non le puo' nemmeno vedere.
        """
        with store._read() as db:
            columns = {row["name"] for row in db.execute("PRAGMA table_info(community_profiles)")}

        assert not [name for name in columns if "photo" in name or "image" in name]

    def test_the_level_goes_up_not_the_inventory(self, store: Store) -> None:
        """§2: sale un valore calcolato, e da li' non si torna indietro.

        Il server riceve `equipaggiato` e **non puo' ricostruire** quali rinvii
        uno abbia: fuori portata per costruzione, come S5.
        """
        ragno = register(store, "ragno")
        store.publish_community_profile(profile_of(ragno, level="semi-equipaggiato"))

        stored = store.community_profile(ragno)
        assert stored is not None
        assert stored.equipment_levels == {"climbing": "semi-equipaggiato"}


class TestASuspensionSurvivesTheDeletion:
    """D397, D636: cancellarsi non e' il modo di togliersi la sospensione."""

    def test_whoever_comes_back_comes_back_suspended(self, store: Store) -> None:
        ragno = register(store, "ragno")
        store.suspend_from_community(user_id=ragno, reason="molestie", by="op-1", now=NOW)

        store.forget_user(ragno, now=NOW)
        again = store.create_user(
            user_id="id-ragno-2", email="ragno@example.invalid", user_tag="ragno2", now=NOW
        )

        assert store.is_suspended(again.user_id)

    def test_only_the_impression_stays_never_the_email(self, store: Store) -> None:
        ragno = register(store, "ragno")
        store.suspend_from_community(user_id=ragno, reason="molestie", by="op-1", now=NOW)

        store.forget_user(ragno, now=NOW)

        with store._read() as db:
            rows = [tuple(row) for row in db.execute("SELECT * FROM suspended_emails")]
        assert len(rows) == 1
        assert not any("ragno" in str(value) for value in rows[0])

    def test_whoever_was_not_suspended_leaves_nothing(self, store: Store) -> None:
        ragno = register(store, "ragno")

        store.forget_user(ragno, now=NOW)

        with store._read() as db:
            assert db.execute("SELECT COUNT(*) FROM suspended_emails").fetchone()[0] == 0

    def test_the_key_lives_beside_the_database(self, tmp_path) -> None:
        path = str(tmp_path / "4monkeys.sqlite3")
        first = Store(path)
        ragno = register(first, "ragno")
        first.suspend_from_community(user_id=ragno, reason="molestie", by="op-1", now=NOW)
        first.forget_user(ragno, now=NOW)
        first.close()

        # **Dopo un riavvio la chiave e' la stessa**, o l'impronta non
        # ritroverebbe nessuno.
        second = Store(path)
        again = second.create_user(
            user_id="id-ragno-2", email="ragno@example.invalid", user_tag="ragno2", now=NOW
        )
        assert second.is_suspended(again.user_id)
        second.close()


class TestIlLivelloPerDisciplina:
    """D679: la mappa e' chiusa e una riga di prima non e' un livello."""

    def test_una_riga_scritta_prima_si_legge_come_nessun_livello(self, store):
        from four_monkeys_api.store import _levels_from_column

        assert _levels_from_column("equipaggiato") == {}
        assert _levels_from_column('{"climbing": "nullo"}') == {"climbing": "nullo"}
