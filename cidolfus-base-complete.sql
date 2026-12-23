-- Cidolfus : schéma complet (migrations 001 à 010) pour une base neuve. À exécuter une seule fois.
BEGIN;
-- Cidolfus — profils et qualifications (Neon + Better Auth).
-- Les comptes vivent dans neon_auth."user" (géré par Neon). L'app garde ici
-- ce que l'administrateur valide : statut, rôle, qualifications.
-- Le navigateur passe par la Data API avec le JWT : auth.uid() = id de l'utilisateur.

create type statut_compte as enum ('en_attente', 'actif', 'desactive');

create table public.profils (
  id uuid primary key default auth.uid(),
  matricule text not null unique,
  grade text not null,
  nom_complet text not null,
  unite text not null,
  statut statut_compte not null default 'en_attente',
  role text not null default 'operateur' check (role in ('operateur', 'chef_de_salle', 'admin')),
  cree_le timestamptz not null default now()
);

create table public.qualifications (
  profil_id uuid not null references public.profils (id) on delete cascade,
  poste text not null check (poste in ('MC', 'FC', 'AC', 'TPO', 'ASO', 'SMO')),
  confirmee boolean not null default false,
  primary key (profil_id, poste)
);

alter table public.profils enable row level security;
alter table public.qualifications enable row level security;

grant usage on schema public to authenticated;
grant select, insert on public.profils, public.qualifications to authenticated;

-- Chacun lit sa fiche ; une demande se crée en attente, rôle opérateur, jamais autre chose.
create policy profils_lire_soi on public.profils for select to authenticated using (id = auth.uid());
create policy profils_demande on public.profils for insert to authenticated
  with check (id = auth.uid() and statut = 'en_attente' and role = 'operateur');

-- Qualifications déclarées non confirmées ; l'admin les confirme à l'activation.
create policy quals_lire_soi on public.qualifications for select to authenticated using (profil_id = auth.uid());
create policy quals_demande on public.qualifications for insert to authenticated
  with check (profil_id = auth.uid() and confirmee = false);
-- Cidolfus — vacation : postes, prise de service, armement, main courante, vols, radios.
-- Sécurité : tout passe par la RLS ; seuls les comptes « actif » lisent ou écrivent.
-- La main courante est en ajout seul (aucun UPDATE/DELETE accordé). Les entrées automatiques
-- sont écrites par des triggers (security definer), jamais par le navigateur.

-- Qui suis-je ? (security definer : lit profils sans dépendre de sa RLS)
create function public.est_actif() returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from profils where id = auth.uid() and statut = 'actif')
$$;
create function public.mon_role() returns text language sql stable security definer set search_path = public as $$
  select role from profils where id = auth.uid() and statut = 'actif'
$$;
create function public.signature(p uuid) returns text language sql stable security definer set search_path = public as $$
  select grade || ' ' || nom_complet from profils where id = p
$$;

-- Postes et check-lists (MANEX ch. 3 § 1.1–1.2, repris de la v1)
create table public.postes (
  code text primary key,
  libelle text not null,
  qualification text not null,
  phases text not null,
  ordre int not null
);
create table public.controles (
  id serial primary key,
  poste_code text not null references postes (code),
  ordre int not null,
  libelle text not null,
  unique (poste_code, ordre)
);

insert into postes values
  ('MC', 'Master Controller', 'Officier contrôleur de défense aérienne', 'A, B', 1),
  ('FC', 'Contrôleur En-Route-Interception', 'Contrôleur En-Route-Interception', 'A, B', 2),
  ('AC', 'Assistant contrôleur', 'Contrôleur aérien', 'A, B', 3),
  ('TPO', 'Track Production Officer', 'Opérateur de surveillance aérienne', 'A (optimal), B selon charge', 4),
  ('ASO', 'Opérateur de surveillance', 'Opérateur de surveillance aérienne', 'A, B, C', 5),
  ('SMO', 'Technicien C2', 'Technicien C2', 'A, B', 6);

insert into controles (poste_code, ordre, libelle) values
  ('MC', 1, 'Briefing matinal de la situation opérationnelle effectué'),
  ('MC', 2, 'Consignes du cahier de marche prises'),
  ('MC', 3, 'Situation aérienne générale vérifiée sur la zone'),
  ('MC', 4, 'Zones GOR et survols du jour passés en revue'),
  ('FC', 1, 'Journal de bord FC ouvert (jour à 07h30Z)'),
  ('FC', 2, 'Cabine(s) armée(s) selon l''activité'),
  ('FC', 3, 'Assistant contrôleur en place'),
  ('FC', 4, 'Rappel : 3 vols simultanés à éviter (2 maximum, sauf tests ou entraînement)'),
  ('AC', 1, 'Coordination des cabines établie'),
  ('AC', 2, 'Coordination ASECNA (tours, CRNA) établie'),
  ('TPO', 1, 'Mise en place faite, consignes du cahier de marche prises'),
  ('TPO', 2, 'Images état Radar et System affichées'),
  ('TPO', 3, 'Autorisations de survol de la zone exploitées'),
  ('TPO', 4, 'Menu d''alertes opérateurs visualisé'),
  ('TPO', 5, 'Plans de vol en attente visualisés'),
  ('TPO', 6, 'Zones à statuts particuliers (ACM) visualisées'),
  ('ASO', 1, 'Veille des fréquences communes et de détresse'),
  ('ASO', 2, 'Classification confirmée avec le MC'),
  ('SMO', 1, 'État de la station vérifié'),
  ('SMO', 2, 'Liaisons de données vérifiées'),
  ('SMO', 3, 'État des radars vérifié'),
  ('SMO', 4, 'État des radios vérifié');

-- Main courante : ajout seul
create table public.journal (
  id bigserial primary key,
  horodatage timestamptz not null default now(),
  auteur_id uuid not null default auth.uid(),
  type text not null default 'libre' check (type in ('auto', 'libre', 'rectificatif')),
  texte text not null check (length(trim(texte)) between 1 and 1000),
  important boolean not null default false,
  rectifie_id bigint references journal (id)
);
create index journal_horodatage on journal (horodatage desc);

create function public.ecrire_journal(texte text, important boolean default false) returns void
language sql security definer set search_path = public as $$
  insert into journal (auteur_id, type, texte, important) values (auth.uid(), 'auto', texte, important)
$$;
revoke execute on function public.ecrire_journal(text, boolean) from public;

-- Prise de service : un poste = une personne ; une personne = un poste ouvert
create table public.prises_de_service (
  id uuid primary key default gen_random_uuid(),
  poste_code text not null references postes (code),
  profil_id uuid not null default auth.uid() references profils (id),
  debut timestamptz not null default now(),
  arme_le timestamptz,
  defaut_motif text,
  defaut_le timestamptz,
  fin timestamptz
);
create unique index un_titulaire_par_poste on prises_de_service (poste_code) where fin is null;
create unique index un_poste_par_personne on prises_de_service (profil_id) where fin is null;

create table public.controles_coches (
  prise_id uuid not null references prises_de_service (id),
  controle_id int not null references controles (id),
  coche_le timestamptz not null default now(),
  primary key (prise_id, controle_id)
);

-- Règles métier de la prise de service, appliquées par la base
create function public.regles_prise() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    if not exists (select 1 from qualifications where profil_id = new.profil_id and poste = new.poste_code and confirmee) then
      raise exception 'Qualification % non confirmée', new.poste_code using errcode = '42501';
    end if;
    new.debut := now(); new.arme_le := null; new.defaut_le := null; new.defaut_motif := null; new.fin := null;
    return new;
  end if;
  -- UPDATE : on ne change ni le poste, ni le titulaire, ni le début ; une prise close reste close
  if new.poste_code <> old.poste_code or new.profil_id <> old.profil_id or new.debut <> old.debut or old.fin is not null then
    raise exception 'Modification interdite' using errcode = '42501';
  end if;
  if new.arme_le is not null and old.arme_le is null then
    if (select count(*) from controles_coches where prise_id = new.id) < (select count(*) from controles where poste_code = new.poste_code) then
      raise exception 'Check-list incomplète' using errcode = '23514';
    end if;
    new.arme_le := now(); new.defaut_le := null; new.defaut_motif := null;
    perform ecrire_journal('Poste ' || new.poste_code || ' armé par ' || signature(new.profil_id));
  end if;
  if new.defaut_motif is not null and old.defaut_motif is distinct from new.defaut_motif then
    if length(trim(new.defaut_motif)) < 3 then raise exception 'Motif obligatoire' using errcode = '23514'; end if;
    new.defaut_le := now(); new.arme_le := null;
    perform ecrire_journal('Défaut poste ' || new.poste_code || ' : ' || new.defaut_motif || ' (' || signature(new.profil_id) || ')', true);
  end if;
  if new.fin is not null and old.fin is null then
    new.fin := now();
    perform ecrire_journal('Poste ' || new.poste_code || ' quitté par ' || signature(new.profil_id));
  end if;
  return new;
end $$;
create trigger regles_prise before insert or update on prises_de_service for each row execute function regles_prise();

-- Vols du jour : jamais supprimés (phase « Annulé »)
create table public.vols (
  id uuid primary key default gen_random_uuid(),
  jour date not null default (now() at time zone 'utc')::date,
  escadron text not null,
  tag text not null default '' check (tag in ('', 'EVASAN', 'SAR', 'QRA', 'Entraînement')),
  indicatif text not null check (length(trim(indicatif)) between 2 and 20),
  aeronef text not null default '',
  mission text not null default '',
  depart text not null check (length(depart) = 4),
  arrivee text not null check (length(arrivee) = 4),
  h_dep time not null,
  h_att time,
  fpl text not null default 'Reçu' check (fpl in ('Reçu', 'Vérifié', 'Clos')),
  phase text not null default 'À venir' check (phase in ('À venir', 'Retardé', 'Décollé', 'Dérouté', 'Atterri', 'Annulé')),
  cree_par uuid not null default auth.uid(),
  maj_le timestamptz not null default now()
);
create index vols_jour on vols (jour, h_dep);

create function public.trace_vol() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    perform ecrire_journal('Vol ' || new.indicatif || ' ' || new.depart || ' → ' || new.arrivee || ' créé (H/DEP ' || to_char(new.h_dep, 'HH24MI') || 'Z)');
  elsif new.phase <> old.phase then
    perform ecrire_journal('Vol ' || new.indicatif || ' : ' || old.phase || ' → ' || new.phase, new.phase in ('Dérouté', 'Annulé'));
  end if;
  new.maj_le := now();
  return new;
end $$;
create trigger trace_vol before insert or update on vols for each row execute function trace_vol();

-- Radios : 7 lignes fixes, mises à jour par le SMO armé (ou chef de salle / admin)
create table public.radios (
  code text primary key,
  ordre int not null,
  etat text not null default 'non_verifiee' check (etat in ('non_verifiee', 'ok', 'panne')),
  observation text not null default '',
  controle_le timestamptz,
  controle_par uuid
);
insert into radios (code, ordre) values ('VHF1', 1), ('VHF1D', 2), ('VHF2', 3), ('VHF3', 4), ('UHF1', 5), ('UHF2', 6), ('UHF3', 7);

create function public.peut_gerer_radios() returns boolean language sql stable security definer set search_path = public as $$
  select mon_role() in ('chef_de_salle', 'admin')
      or exists (select 1 from prises_de_service where profil_id = auth.uid() and poste_code = 'SMO' and fin is null and arme_le is not null)
$$;

create function public.trace_radio() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.code <> old.code then raise exception 'Modification interdite' using errcode = '42501'; end if;
  if new.etat = 'panne' and length(trim(new.observation)) < 3 then raise exception 'Observation obligatoire' using errcode = '23514'; end if;
  new.controle_le := now(); new.controle_par := auth.uid();
  if new.etat <> old.etat then
    perform ecrire_journal('Radio ' || new.code || ' : ' || case new.etat when 'ok' then 'OK' when 'panne' then 'PANNE — ' || new.observation else 'non vérifiée' end, new.etat = 'panne');
  end if;
  return new;
end $$;
create trigger trace_radio before update on radios for each row execute function trace_radio();

-- Droits
alter table postes enable row level security;
alter table controles enable row level security;
alter table journal enable row level security;
alter table prises_de_service enable row level security;
alter table controles_coches enable row level security;
alter table vols enable row level security;
alter table radios enable row level security;

grant select on postes, controles, journal, prises_de_service, controles_coches, vols, radios to authenticated;
grant insert on journal, prises_de_service, controles_coches, vols to authenticated;
grant update on prises_de_service, vols, radios to authenticated;
grant usage on sequence journal_id_seq to authenticated;
-- Le profil d'un collègue (grade, nom) s'affiche partout : lecture des profils actifs pour les actifs
create policy profils_lire_actifs on profils for select to authenticated using (est_actif() and statut = 'actif');
create policy quals_lire_actifs on qualifications for select to authenticated using (est_actif());

create policy lire on postes for select to authenticated using (est_actif());
create policy lire on controles for select to authenticated using (est_actif());
create policy lire on journal for select to authenticated using (est_actif());
create policy ecrire on journal for insert to authenticated
  with check (est_actif() and auteur_id = auth.uid() and type in ('libre', 'rectificatif'));

create policy lire on prises_de_service for select to authenticated using (est_actif());
create policy prendre on prises_de_service for insert to authenticated with check (est_actif() and profil_id = auth.uid());
create policy mettre_a_jour on prises_de_service for update to authenticated
  using (est_actif() and profil_id = auth.uid()) with check (profil_id = auth.uid());

create policy lire on controles_coches for select to authenticated using (est_actif());
create policy cocher on controles_coches for insert to authenticated with check (
  est_actif() and exists (
    select 1 from prises_de_service p join controles c on c.poste_code = p.poste_code
    where p.id = prise_id and c.id = controle_id and p.profil_id = auth.uid() and p.fin is null and p.arme_le is null));

create policy lire on vols for select to authenticated using (est_actif());
create policy creer on vols for insert to authenticated with check (est_actif() and cree_par = auth.uid());
create policy mettre_a_jour on vols for update to authenticated using (est_actif()) with check (est_actif());

create policy lire on radios for select to authenticated using (est_actif());
create policy mettre_a_jour on radios for update to authenticated using (peut_gerer_radios()) with check (peut_gerer_radios());
-- Liens vers profils pour afficher l'auteur (grade, nom) d'une entrée ou d'un vol via la Data API.
alter table public.journal add constraint journal_auteur_fk foreign key (auteur_id) references public.profils (id);
alter table public.vols add constraint vols_cree_par_fk foreign key (cree_par) references public.profils (id);
alter table public.radios add constraint radios_controle_par_fk foreign key (controle_par) references public.profils (id);
-- Administration : valider les demandes, confirmer les qualifications, rôles, désactivation.
-- Un admin ne peut pas modifier son propre rôle ni son propre statut. Chaque action va en main courante.
create function public.est_admin() returns boolean language sql stable security definer set search_path = public as $$
  select coalesce(mon_role() = 'admin', false)
$$;

grant update (statut, role) on profils to authenticated;
grant update (confirmee) on qualifications to authenticated;

create policy profils_admin_lire on profils for select to authenticated using (est_admin());
create policy profils_admin_maj on profils for update to authenticated using (est_admin()) with check (est_admin());
create policy quals_admin_lire on qualifications for select to authenticated using (est_admin());
create policy quals_admin_maj on qualifications for update to authenticated using (est_admin()) with check (est_admin());

create function public.trace_profil() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.id = auth.uid() and (new.role <> old.role or new.statut <> old.statut) then
    raise exception 'Vous ne pouvez pas modifier votre propre compte.' using errcode = '23514';
  end if;
  if auth.uid() is null then return new; end if; -- changement fait depuis la console Neon : pas d'auteur
  if new.statut <> old.statut then
    perform ecrire_journal('Compte ' || new.matricule || ' (' || new.grade || ' ' || new.nom_complet || ') : '
      || old.statut || ' → ' || new.statut || ' par ' || signature(auth.uid()));
  end if;
  if new.role <> old.role then
    perform ecrire_journal('Compte ' || new.matricule || ' : rôle ' || new.role || ' attribué par ' || signature(auth.uid()));
  end if;
  return new;
end $$;
create trigger trace_profil before update on profils for each row execute function trace_profil();
-- Détresse (événement horodaté, une seule ouverte à la fois) et relève (sortant signe, entrant prend connaissance).

create table public.detresses (
  id uuid primary key default gen_random_uuid(),
  ouverte_le timestamptz not null default now(),
  ouverte_par uuid not null default auth.uid() references profils (id),
  close_le timestamptz,
  close_par uuid references profils (id),
  resume text
);
create unique index une_detresse_ouverte on detresses ((true)) where close_le is null;

create table public.detresse_points (
  detresse_id uuid not null references detresses (id),
  point_code text not null check (point_code ~ '^[AB][0-9]{1,2}$'),
  coche_le timestamptz not null default now(),
  coche_par uuid not null default auth.uid() references profils (id),
  primary key (detresse_id, point_code)
);

create function public.regles_detresse() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    new.ouverte_le := now(); new.ouverte_par := auth.uid(); new.close_le := null; new.close_par := null; new.resume := null;
    perform ecrire_journal('DÉTRESSE ouverte par ' || signature(auth.uid()), true);
    return new;
  end if;
  if old.close_le is not null or new.ouverte_le <> old.ouverte_le or new.ouverte_par <> old.ouverte_par then
    raise exception 'Modification interdite' using errcode = '42501';
  end if;
  if new.close_le is not null then
    if length(trim(coalesce(new.resume, ''))) < 3 then raise exception 'Résumé obligatoire pour clore' using errcode = '23514'; end if;
    new.close_le := now(); new.close_par := auth.uid(); new.resume := trim(new.resume);
    perform ecrire_journal('DÉTRESSE close (ouverte à ' || to_char(old.ouverte_le at time zone 'utc', 'HH24MI') || 'Z, '
      || (select count(*) from detresse_points where detresse_id = new.id) || ' points cochés) : ' || new.resume
      || ' — ' || signature(auth.uid()), true);
  end if;
  return new;
end $$;
create trigger regles_detresse before insert or update on detresses for each row execute function regles_detresse();

create table public.releves (
  id uuid primary key default gen_random_uuid(),
  genere_le timestamptz not null default now(),
  contenu text not null check (length(contenu) between 10 and 20000),
  sortant_id uuid not null default auth.uid() references profils (id),
  signe_le timestamptz not null default now(),
  entrant_id uuid references profils (id),
  pris_connaissance_le timestamptz
);

create function public.regles_releve() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    if mon_role() not in ('chef_de_salle', 'admin') then
      raise exception 'Réservé au chef de salle' using errcode = '42501';
    end if;
    new.genere_le := now(); new.signe_le := now(); new.sortant_id := auth.uid(); new.entrant_id := null; new.pris_connaissance_le := null;
    -- Les postes sont libérés pour la vacation suivante
    update prises_de_service set fin = now() where fin is null;
    perform ecrire_journal('Relève signée par ' || signature(auth.uid()) || ' (sortant) — postes libérés', true);
    return new;
  end if;
  if old.pris_connaissance_le is not null or new.contenu <> old.contenu or new.sortant_id <> old.sortant_id then
    raise exception 'Relève déjà close' using errcode = '42501';
  end if;
  if auth.uid() = old.sortant_id then
    raise exception 'L''entrant doit être une autre personne que le sortant' using errcode = '23514';
  end if;
  new.entrant_id := auth.uid(); new.pris_connaissance_le := now();
  perform ecrire_journal('Relève : prise de connaissance par ' || signature(auth.uid()) || ' (entrant)', true);
  return new;
end $$;
create trigger regles_releve before insert or update on releves for each row execute function regles_releve();

alter table detresses enable row level security;
alter table detresse_points enable row level security;
alter table releves enable row level security;

grant select, insert, update on detresses, releves to authenticated;
grant select, insert on detresse_points to authenticated;

create policy lire on detresses for select to authenticated using (est_actif());
create policy ouvrir on detresses for insert to authenticated with check (est_actif());
create policy clore on detresses for update to authenticated using (est_actif() and close_le is null) with check (est_actif());
create policy lire on detresse_points for select to authenticated using (est_actif());
create policy cocher on detresse_points for insert to authenticated with check (
  est_actif() and coche_par = auth.uid()
  and exists (select 1 from detresses d where d.id = detresse_id and d.close_le is null));
create policy lire on releves for select to authenticated using (est_actif());
create policy signer on releves for insert to authenticated with check (est_actif());
create policy prendre_connaissance on releves for update to authenticated
  using (est_actif() and pris_connaissance_le is null) with check (est_actif());
-- Invitations : un matricule invité est activé dès sa demande d'accès (rôle donné, qualifications cochées confirmées).
-- Le mot de passe reste choisi par la personne elle-même. Invitation à usage unique.
-- Table invisible depuis le navigateur (aucun droit à authenticated) : créée par l'admin depuis la console.
create table public.invitations (
  matricule text primary key,
  role text not null default 'operateur' check (role in ('operateur', 'chef_de_salle', 'admin')),
  cree_le timestamptz not null default now(),
  utilisee_le timestamptz
);
alter table invitations enable row level security;

create function public.appliquer_invitation() returns trigger language plpgsql security definer set search_path = public as $$
declare r text;
begin
  update invitations set utilisee_le = now() where matricule = new.matricule and utilisee_le is null returning role into r;
  if r is null then return null; end if;
  perform set_config('cidolfus.invitation', 'on', true);
  update profils set statut = 'actif', role = r where id = new.id;
  perform set_config('cidolfus.invitation', 'off', true);
  return null;
end $$;
create trigger appliquer_invitation after insert on profils for each row execute function appliquer_invitation();

create function public.confirmer_si_invite() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from invitations i join profils p on p.matricule = i.matricule where p.id = new.profil_id) then
    update qualifications set confirmee = true where profil_id = new.profil_id and poste = new.poste;
  end if;
  return null;
end $$;
create trigger confirmer_si_invite after insert on qualifications for each row execute function confirmer_si_invite();

-- Un compte ne peut pas changer son propre statut / rôle, sauf pendant l'application d'une invitation.
create or replace function public.trace_profil() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if current_setting('cidolfus.invitation', true) = 'on' then
    perform ecrire_journal('Compte ' || new.matricule || ' (' || new.grade || ' ' || new.nom_complet || ') activé sur invitation, rôle ' || new.role);
    return new;
  end if;
  if new.id = auth.uid() and (new.role <> old.role or new.statut <> old.statut) then
    raise exception 'Vous ne pouvez pas modifier votre propre compte.' using errcode = '23514';
  end if;
  if auth.uid() is null then return new; end if;
  if new.statut <> old.statut then
    perform ecrire_journal('Compte ' || new.matricule || ' (' || new.grade || ' ' || new.nom_complet || ') : '
      || old.statut || ' → ' || new.statut || ' par ' || signature(auth.uid()));
  end if;
  if new.role <> old.role then
    perform ecrire_journal('Compte ' || new.matricule || ' : rôle ' || new.role || ' attribué par ' || signature(auth.uid()));
  end if;
  return new;
end $$;
-- 007 : immatriculation des vols ; check-list complète comme en v1
-- (« Qualification valide » et « Inscrit au cahier de marche » en tête de chaque poste).

alter table public.vols
  add column immatriculation text not null default '' check (length(immatriculation) <= 15);

insert into public.controles (poste_code, ordre, libelle)
select code, o.ordre, o.libelle
from public.postes
cross join (values (-1, 'Qualification valide'), (0, 'Inscrit au cahier de marche')) as o (ordre, libelle)
where not exists (
  select 1 from public.controles c where c.poste_code = postes.code and c.libelle = o.libelle
);
-- 008 : suivi de vol (cycle de vie, heures réelles, report, escale, historique, correction).
-- À appliquer AVANT de mettre en ligne la version de l'app qui l'accompagne, puis rafraîchir le cache
-- de schéma de la Data API (Neon > Data API > Refresh schema cache) : vue, table et fonction nouvelles.
-- N'efface rien : les vols existants gardent leur phase ; leurs heures réelles restent vides (inconnues).

-- « Décollé » s'affiche « En l'air ». En escale = phase Décollé, escale_le rempli et reparti_le vide.
alter table public.vols
  add column decolle_le timestamptz,
  add column atterri_le timestamptz,
  add column dep_initial timestamptz, -- premier départ prévu, gardé quand le vol est reporté
  add column retard_motif text not null default '' check (length(retard_motif) <= 200),
  add column arrivee_reelle text not null default '' check (arrivee_reelle ~ '^([A-Z]{4})?$'), -- si différente de « arrivee »
  add column escale text check (escale ~ '^[A-Z]{4}$'), -- dernière escale ; les précédentes sont dans l'historique
  add column escale_le timestamptz,
  add column reparti_le timestamptz,
  add column escales_s int not null default 0; -- temps au sol cumulé, à déduire du temps de vol

-- Historique par vol : ajout seul, écrit uniquement par la base.
create table public.vols_historique (
  id bigserial primary key,
  vol_id uuid not null references vols (id) deferrable initially deferred, -- écrit avant la ligne du vol à la création
  horodatage timestamptz not null default now(),
  auteur_id uuid not null default auth.uid() references profils (id),
  texte text not null,
  avant jsonb, -- état du vol avant l'action ; null = action non corrigeable (création, FPL, correction)
  corrige_id bigint unique references vols_historique (id) -- cette ligne annule l'action corrige_id
);
create index vols_historique_vol on vols_historique (vol_id, id desc);
alter table vols_historique enable row level security;
grant select on vols_historique to authenticated;
create policy lire on vols_historique for select to authenticated using (est_actif());

-- Heure réelle saisie par l'opérateur : jamais dans le futur, jamais avant l'étape précédente (à la minute près).
create function public.heure_reelle(h timestamptz, apres timestamptz, quoi text) returns timestamptz
language plpgsql stable set search_path = public as $$
begin
  if h > now() + interval '1 minute' then
    raise exception 'Heure réelle (%) dans le futur : vérifiez la date et l''heure (UTC).', quoi using errcode = '23514';
  end if;
  if h < date_trunc('minute', apres) then
    raise exception 'Heure réelle (%) avant l''étape précédente du vol.', quoi using errcode = '23514';
  end if;
  return h;
end $$;

-- Remplace la fonction de 002 (le trigger trace_vol reste en place).
-- Principe : on repart de l'ancienne ligne et on n'y reporte que les champs de l'action reconnue ;
-- tout le reste (identité du vol, heures hors étape) est refusé ou ignoré.
create or replace function public.trace_vol() returns trigger language plpgsql security definer set search_path = public as $$
declare
  d vols;
  en_escale boolean;
  jour_utc date := (now() at time zone 'utc')::date;
  t text;
  important boolean := false;
begin
  if tg_op = 'INSERT' then
    if new.jour < jour_utc - 1 or new.jour > jour_utc + 30 then
      raise exception 'Date du vol hors limites (aujourd''hui à 30 jours).' using errcode = '23514';
    end if;
    new.phase := 'À venir'; new.decolle_le := null; new.atterri_le := null; new.dep_initial := null;
    new.retard_motif := ''; new.arrivee_reelle := ''; new.escale := null; new.escale_le := null;
    new.reparti_le := null; new.escales_s := 0; new.maj_le := now();
    t := 'créé (H/DEP ' || case when new.jour <> jour_utc then to_char(new.jour, 'DD/MM ') else '' end
      || to_char(new.h_dep, 'HH24MI') || 'Z)';
    perform ecrire_journal('Vol ' || new.indicatif || ' ' || new.depart || ' → ' || new.arrivee || ' ' || t);
    insert into vols_historique (vol_id, texte) values (new.id, 'Vol ' || t);
    return new;
  end if;

  -- corriger_vol() restaure un état antérieur et écrit elle-même la trace.
  if current_setting('cidolfus.correction', true) = 'on' then
    new.maj_le := now();
    return new;
  end if;

  d := new;
  new := old;
  new.maj_le := now();
  en_escale := old.escale_le is not null and old.reparti_le is null and old.phase = 'Décollé';

  if d.phase <> old.phase and (old.phase, d.phase) not in (
    ('À venir', 'Retardé'), ('À venir', 'Décollé'), ('À venir', 'Annulé'),
    ('Retardé', 'Décollé'), ('Retardé', 'Annulé'),
    ('Décollé', 'Atterri'), ('Décollé', 'Dérouté'), ('Dérouté', 'Atterri')
  ) then
    raise exception 'Transition interdite : % → %', old.phase, d.phase using errcode = '23514';
  end if;
  new.phase := d.phase;

  if d.phase = 'Retardé' and (old.phase <> 'Retardé' or (d.jour, d.h_dep) is distinct from (old.jour, old.h_dep)) then
    new.dep_initial := coalesce(old.dep_initial, (old.jour + old.h_dep) at time zone 'utc');
    new.jour := d.jour; new.h_dep := d.h_dep; new.h_att := d.h_att;
    new.retard_motif := trim(d.retard_motif);
    if (d.jour, d.h_dep) is distinct from (old.jour, old.h_dep) then
      if (d.jour + d.h_dep) at time zone 'utc' <= new.dep_initial or d.jour > jour_utc + 30 then
        raise exception 'Le nouveau départ doit être après le départ prévu initialement, dans les 30 jours.' using errcode = '23514';
      end if;
      t := 'Retardé, nouveau départ ' || to_char(new.jour, 'DD/MM ') || to_char(new.h_dep, 'HH24MI') || 'Z';
    else
      t := 'Retardé, heure à confirmer';
    end if;
    if new.retard_motif <> '' then t := t || ' (' || new.retard_motif || ')'; end if;

  elsif d.phase <> old.phase then
    if d.phase = 'Décollé' then
      new.decolle_le := heure_reelle(coalesce(d.decolle_le, now()),
        coalesce(old.dep_initial, (old.jour + old.h_dep) at time zone 'utc') - interval '24 hours', 'décollage');
      t := 'Décollé à ' || to_char(new.decolle_le at time zone 'utc', 'HH24MI') || 'Z';
    elsif d.phase = 'Dérouté' then
      if en_escale then raise exception 'Vol en escale : enregistrez d''abord le redécollage.' using errcode = '23514'; end if;
      new.arrivee_reelle := d.arrivee_reelle; new.h_att := d.h_att;
      t := 'Dérouté' || case when new.arrivee_reelle <> '' then ' vers ' || new.arrivee_reelle else '' end
        || case when new.h_att is distinct from old.h_att then ', H/ATT ' || to_char(new.h_att, 'HH24MI') || 'Z' else '' end;
      important := true;
    elsif d.phase = 'Atterri' then
      if en_escale then -- le vol s'arrête à l'escale
        new.atterri_le := old.escale_le; new.arrivee_reelle := old.escale;
      else
        new.atterri_le := heure_reelle(coalesce(d.atterri_le, now()), coalesce(old.reparti_le, old.decolle_le), 'atterrissage');
      end if;
      t := 'Atterri à ' || to_char(new.atterri_le at time zone 'utc', 'HH24MI') || 'Z, '
        || coalesce(nullif(new.arrivee_reelle, ''), new.arrivee);
    else
      t := 'Annulé';
      important := true;
    end if;

  elsif d.escale_le is distinct from old.escale_le then
    if old.phase <> 'Décollé' or en_escale or d.escale is null or d.escale_le is null then
      raise exception 'Escale impossible : le vol doit être en l''air, avec le terrain (code OACI).' using errcode = '23514';
    end if;
    new.escale := d.escale;
    new.escale_le := heure_reelle(d.escale_le, coalesce(old.reparti_le, old.decolle_le), 'escale');
    new.reparti_le := null;
    t := 'Escale ' || new.escale || ' à ' || to_char(new.escale_le at time zone 'utc', 'HH24MI') || 'Z';

  elsif d.reparti_le is distinct from old.reparti_le then
    if not en_escale or d.reparti_le is null then
      raise exception 'Redécollage impossible : le vol n''est pas en escale.' using errcode = '23514';
    end if;
    new.reparti_le := heure_reelle(d.reparti_le, old.escale_le, 'redécollage');
    new.escales_s := old.escales_s + greatest(0, extract(epoch from new.reparti_le - old.escale_le))::int;
    t := 'Redécollé de ' || old.escale || ' à ' || to_char(new.reparti_le at time zone 'utc', 'HH24MI') || 'Z';

  elsif d.h_att is distinct from old.h_att then
    if old.phase in ('Atterri', 'Annulé') or d.h_att is null then
      raise exception 'H/ATT non modifiable : le vol est terminé.' using errcode = '23514';
    end if;
    new.h_att := d.h_att;
    t := 'H/ATT révisée : ' || coalesce(to_char(old.h_att, 'HH24MI') || 'Z → ', '') || to_char(new.h_att, 'HH24MI') || 'Z';
  end if;

  if t is not null then
    perform ecrire_journal('Vol ' || new.indicatif || ' : '
      || case when new.phase <> old.phase then old.phase || ' → ' else '' end || t, important);
    insert into vols_historique (vol_id, texte, avant) values (new.id, t, to_jsonb(old));
  end if;
  if d.fpl <> old.fpl then
    new.fpl := d.fpl;
    insert into vols_historique (vol_id, texte) values (new.id, 'FPL : ' || old.fpl || ' → ' || new.fpl);
  elsif t is null then
    raise exception 'Modification interdite' using errcode = '42501';
  end if;
  return new;
end $$;

-- Corriger un clic erroné : annule la DERNIÈRE action du vol (celle que l'opérateur a sous les yeux).
-- L'action annulée reste dans l'historique, la correction s'y ajoute avec son auteur et son motif.
create function public.corriger_vol(p_action bigint, p_motif text) returns void
language plpgsql security definer set search_path = public as $$
declare
  a vols_historique;
  v vols;
begin
  if not est_actif() then raise exception 'Compte inactif' using errcode = '42501'; end if;
  if length(trim(coalesce(p_motif, ''))) not between 3 and 200 then
    raise exception 'Motif de la correction obligatoire.' using errcode = '23514';
  end if;
  select * into a from vols_historique where id = p_action;
  perform 1 from vols where id = a.vol_id for update; -- deux corrections simultanées passent l'une après l'autre
  if a.id is null or a.id is distinct from (
    select max(h.id) from vols_historique h
    where h.vol_id = a.vol_id and h.avant is not null
      and not exists (select 1 from vols_historique c where c.corrige_id = h.id)
  ) then
    raise exception 'Seule la dernière action du vol se corrige. Actualisez.' using errcode = '23514';
  end if;
  v := jsonb_populate_record(null::vols, a.avant);
  perform set_config('cidolfus.correction', 'on', true);
  update vols set phase = v.phase, jour = v.jour, h_dep = v.h_dep, h_att = v.h_att, dep_initial = v.dep_initial,
    retard_motif = v.retard_motif, decolle_le = v.decolle_le, atterri_le = v.atterri_le,
    arrivee_reelle = v.arrivee_reelle, escale = v.escale, escale_le = v.escale_le, reparti_le = v.reparti_le,
    escales_s = v.escales_s
  where id = a.vol_id;
  perform set_config('cidolfus.correction', 'off', true);
  insert into vols_historique (vol_id, texte, corrige_id)
    values (a.vol_id, 'Correction : « ' || a.texte || ' » annulé (' || trim(p_motif) || ')', a.id);
  perform ecrire_journal('Vol ' || v.indicatif || ' : correction, « ' || a.texte || ' » annulé, retour à '
    || v.phase || ' (' || trim(p_motif) || ')');
end $$;
revoke execute on function public.corriger_vol(bigint, text) from public;
grant execute on function public.corriger_vol(bigint, text) to authenticated;

-- Vols à suivre maintenant : ceux du jour UTC, plus tout vol non terminé quel que soit son jour (reporté,
-- encore en l'air à minuit, oublié), plus ceux terminés aujourd'hui. L'heure est celle du serveur.
create view public.vols_suivis with (security_invoker = true) as
select * from public.vols
where jour = (now() at time zone 'utc')::date
   or phase in ('À venir', 'Retardé', 'Décollé', 'Dérouté')
   or atterri_le >= date_trunc('day', now(), 'UTC')
   or (phase = 'Annulé' and maj_le >= date_trunc('day', now(), 'UTC'));
grant select on public.vols_suivis to authenticated;
-- 009 : administration complète (invitations, libération d'un poste, correction d'une fiche, qualifications).
-- À exécuter en une seule transaction. Rien n'est supprimé. Après application : rafraîchir le cache de schéma
-- de la Data API (Neon > Data API > Refresh schema cache), sinon les nouvelles colonnes restent invisibles.

-- ── Invitations ────────────────────────────────────────────────────────────────────────────────────────────
-- Une invitation ouvre un compte déjà actif à qui connaît le matricule : elle expire au bout de 7 jours
-- (les invitations existantes non utilisées expirent donc 7 jours après cette migration), s'annule sans
-- s'effacer, et ne donne jamais le rôle admin depuis l'application.
alter table public.invitations
  add column cree_par uuid default auth.uid() references public.profils (id),
  add column expire_le timestamptz not null default now() + interval '7 days',
  add column annulee_le timestamptz,
  add column utilisee_par uuid; -- sans clé étrangère : une 2e clé vers profils casserait la jointure « auteur »

-- « ab12 » et « AB12 » sont la même personne (l'adresse de connexion ignore déjà la casse).
-- Si cette ligne échoue, deux fiches ne diffèrent que par la casse : à régler à la main avant de continuer.
create unique index profils_matricule_sans_casse on public.profils (upper(matricule));

grant select, insert (matricule, role), update (annulee_le) on public.invitations to authenticated;
create policy invitations_admin_lire on public.invitations for select to authenticated using (est_admin());
create policy invitations_admin_creer on public.invitations for insert to authenticated with check (est_admin());
create policy invitations_admin_maj on public.invitations for update to authenticated
  using (est_admin()) with check (est_admin());

create function public.regles_invitation() returns trigger language plpgsql security definer set search_path = public as $$
declare action text;
begin
  -- Utilisation par appliquer_invitation() (trigger imbriqué) : rien à contrôler.
  if tg_op = 'UPDATE' and (pg_trigger_depth() > 1 or auth.uid() is null) then return new; end if;

  if tg_op = 'INSERT' then
    new.matricule := upper(regexp_replace(new.matricule, '\s', '', 'g'));
    if new.matricule !~ '^[A-Z0-9._-]{2,30}$' then
      raise exception 'Matricule invalide : 2 à 30 lettres ou chiffres.' using errcode = '23514';
    end if;
    new.cree_le := now(); new.utilisee_le := null; new.utilisee_par := null; new.annulee_le := null; new.cree_par := auth.uid();
    new.expire_le := now() + interval '7 days';
    action := 'créée';
  else
    if old.utilisee_le is not null then
      raise exception 'Cette invitation a déjà été utilisée.' using errcode = '23514';
    end if;
    if new.matricule <> old.matricule or new.role <> old.role then
      raise exception 'Modification interdite' using errcode = '42501';
    end if;
    if new.annulee_le is not null and old.annulee_le is null then
      new := old; new.annulee_le := now();
      action := 'annulée';
    elsif new.annulee_le is null and (old.annulee_le is not null or old.expire_le <= now()) then
      new := old; new.annulee_le := null; new.cree_le := now(); new.cree_par := auth.uid();
      new.expire_le := now() + interval '7 days';
      action := 'renouvelée';
    else
      return old; -- rien à changer
    end if;
  end if;

  if action <> 'annulée' then
    if exists (select 1 from profils where upper(matricule) = upper(new.matricule)) then
      raise exception 'Ce matricule a déjà un compte : gérez-le dans l''onglet Comptes.' using errcode = '23514';
    end if;
    if auth.uid() is not null and new.role = 'admin' then
      raise exception 'Le rôle administrateur ne se donne pas par invitation : attribuez-le après activation.' using errcode = '23514';
    end if;
  end if;
  if auth.uid() is not null then
    -- Matricule masqué : la main courante est lue par toute la salle et le matricule suffit à utiliser l'invitation.
    perform ecrire_journal('Invitation …' || right(new.matricule, 2) || ' (' || new.role || ') ' || action || ' par ' || signature(auth.uid()));
  end if;
  return new;
end $$;
create trigger regles_invitation before insert or update on public.invitations
  for each row execute function regles_invitation();

create or replace function public.appliquer_invitation() returns trigger language plpgsql security definer set search_path = public as $$
declare r text;
begin
  update invitations set utilisee_le = now(), utilisee_par = new.id
    where upper(matricule) = upper(new.matricule) and utilisee_le is null and annulee_le is null and expire_le > now()
    returning role into r;
  if r is null then return null; end if;
  perform set_config('cidolfus.invitation', 'on', true);
  update profils set statut = 'actif', role = r where id = new.id;
  perform set_config('cidolfus.invitation', 'off', true);
  return null;
end $$;

-- Corrige une faille de la 006 : une personne invitée pouvait, des mois plus tard, s'ajouter une qualification
-- aussitôt confirmée. Seules celles déclarées dans la foulée de l'inscription sont confirmées.
create or replace function public.confirmer_si_invite() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if not new.confirmee and exists (
    select 1 from invitations where utilisee_par = new.profil_id and utilisee_le > now() - interval '10 minutes'
  ) then
    update qualifications set confirmee = true where profil_id = new.profil_id and poste = new.poste;
  end if;
  return null;
end $$;

-- ── Comptes : correction de la fiche ───────────────────────────────────────────────────────────────────────
-- Le matricule ne se corrige pas : c'est l'identifiant de connexion.
grant update (grade, nom_complet, unite) on public.profils to authenticated;

-- Une fiche trop longue ferait échouer l'écriture en main courante (1000 caractères), donc toute action sur elle.
alter table public.profils add constraint profils_longueurs check (
  length(trim(matricule)) between 1 and 60 and length(trim(grade)) between 1 and 30
  and length(trim(nom_complet)) between 1 and 120 and length(trim(unite)) between 1 and 120) not valid;

create or replace function public.trace_profil() returns trigger language plpgsql security definer set search_path = public as $$
declare corrections text;
begin
  if current_setting('cidolfus.invitation', true) = 'on' then
    perform ecrire_journal('Compte ' || new.matricule || ' (' || new.grade || ' ' || new.nom_complet || ') activé sur invitation, rôle ' || new.role);
    return new;
  end if;
  if new.id = auth.uid() and (new.role <> old.role or new.statut <> old.statut) then
    raise exception 'Vous ne pouvez pas modifier votre propre compte.' using errcode = '23514';
  end if;
  if auth.uid() is null then return new; end if; -- changement fait depuis la console Neon : pas d'auteur
  if new.id <> old.id or new.matricule <> old.matricule or new.cree_le <> old.cree_le then
    raise exception 'Modification interdite' using errcode = '42501';
  end if;
  new.grade := trim(new.grade); new.nom_complet := trim(new.nom_complet); new.unite := trim(new.unite);
  corrections := concat_ws(', ',
    case when new.grade <> old.grade then 'grade ' || old.grade || ' → ' || new.grade end,
    case when new.nom_complet <> old.nom_complet then 'nom ' || old.nom_complet || ' → ' || new.nom_complet end,
    case when new.unite <> old.unite then 'unité ' || old.unite || ' → ' || new.unite end);
  if corrections <> '' then
    perform ecrire_journal('Compte ' || new.matricule || ' : fiche corrigée (' || corrections || ') par ' || signature(auth.uid()));
  end if;
  if new.statut <> old.statut then
    perform ecrire_journal('Compte ' || new.matricule || ' (' || new.grade || ' ' || new.nom_complet || ') : '
      || old.statut || ' → ' || new.statut || ' par ' || signature(auth.uid()));
    -- Un compte désactivé ne peut plus quitter son poste lui-même : on le libère.
    if new.statut = 'desactive' then
      update prises_de_service set fin = now(), liberation_motif = 'compte désactivé' where profil_id = new.id and fin is null;
    end if;
  end if;
  if new.role <> old.role then
    perform ecrire_journal('Compte ' || new.matricule || ' : rôle ' || new.role || ' attribué par ' || signature(auth.uid()));
  end if;
  return new;
end $$;

-- ── Qualifications : ajout par l'admin, et chaque confirmation ou retrait tracé ────────────────────────────
create policy quals_admin_ajouter on public.qualifications for insert to authenticated with check (est_admin());

create function public.trace_qualifications() returns trigger language plpgsql security definer set search_path = public as $$
declare l record;
begin
  if auth.uid() is null then return null; end if;
  if tg_op = 'INSERT' then
    for l in select p.matricule, string_agg(n.poste, ', ' order by n.poste) as postes
      from nouvelles n join profils p on p.id = n.profil_id where n.confirmee group by p.matricule
    loop
      perform ecrire_journal('Compte ' || l.matricule || ' : qualification ajoutée ' || l.postes || ' par ' || signature(auth.uid()));
    end loop;
    return null;
  end if;
  for l in select p.matricule, n.confirmee, string_agg(n.poste, ', ' order by n.poste) as postes
    from nouvelles n join anciennes a using (profil_id, poste) join profils p on p.id = n.profil_id
    where n.confirmee <> a.confirmee group by p.matricule, n.confirmee
  loop
    perform ecrire_journal('Compte ' || l.matricule || ' : qualification ' || case when l.confirmee then 'confirmée ' else 'retirée ' end
      || l.postes || case when pg_trigger_depth() > 1 then ' sur invitation' else ' par ' || signature(auth.uid()) end);
  end loop;
  return null;
end $$;
create trigger trace_qualifications_ajout after insert on public.qualifications
  referencing new table as nouvelles for each statement execute function trace_qualifications();
create trigger trace_qualifications_maj after update on public.qualifications
  referencing old table as anciennes new table as nouvelles for each statement execute function trace_qualifications();

-- ── Postes : libération par l'admin, avec motif ────────────────────────────────────────────────────────────
-- Pas de colonne « libéré par » : l'auteur est dans la main courante (une 2e clé vers profils casserait la
-- jointure « titulaire » de la Data API).
alter table public.prises_de_service
  add column liberation_motif text check (length(trim(liberation_motif)) between 3 and 300);

create policy liberer on public.prises_de_service for update to authenticated
  using (est_admin() and fin is null) with check (est_admin());

create or replace function public.regles_prise() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    if not exists (select 1 from qualifications where profil_id = new.profil_id and poste = new.poste_code and confirmee) then
      raise exception 'Qualification % non confirmée', new.poste_code using errcode = '42501';
    end if;
    new.debut := now(); new.arme_le := null; new.defaut_le := null; new.defaut_motif := null; new.fin := null;
    new.liberation_motif := null;
    return new;
  end if;
  -- UPDATE : on ne change ni le poste, ni le titulaire, ni le début ; une prise close reste close
  if new.poste_code <> old.poste_code or new.profil_id <> old.profil_id or new.debut <> old.debut or old.fin is not null then
    raise exception 'Modification interdite' using errcode = '42501';
  end if;
  if pg_trigger_depth() = 1 then
    if auth.uid() = old.profil_id then
      new.liberation_motif := null; -- le titulaire quitte son poste, il ne le « libère » pas
    elsif auth.uid() is not null then
      -- Un admin ne peut que libérer le poste d'un autre : ni armer, ni signaler un défaut à sa place.
      if new.arme_le is distinct from old.arme_le or new.defaut_le is distinct from old.defaut_le
        or new.defaut_motif is distinct from old.defaut_motif or new.fin is null then
        raise exception 'Modification interdite' using errcode = '42501';
      end if;
      if length(trim(coalesce(new.liberation_motif, ''))) < 3 then
        raise exception 'Indiquez le motif de la libération.' using errcode = '23514';
      end if;
    end if;
  end if;
  if new.arme_le is not null and old.arme_le is null then
    if (select count(*) from controles_coches where prise_id = new.id) < (select count(*) from controles where poste_code = new.poste_code) then
      raise exception 'Check-list incomplète' using errcode = '23514';
    end if;
    new.arme_le := now(); new.defaut_le := null; new.defaut_motif := null;
    perform ecrire_journal('Poste ' || new.poste_code || ' armé par ' || signature(new.profil_id));
  end if;
  if new.defaut_motif is not null and old.defaut_motif is distinct from new.defaut_motif then
    if length(trim(new.defaut_motif)) < 3 then raise exception 'Motif obligatoire' using errcode = '23514'; end if;
    new.defaut_le := now(); new.arme_le := null;
    perform ecrire_journal('Défaut poste ' || new.poste_code || ' : ' || new.defaut_motif || ' (' || signature(new.profil_id) || ')', true);
  end if;
  if new.fin is not null and old.fin is null then
    new.fin := now();
    if new.liberation_motif is not null then
      new.liberation_motif := trim(new.liberation_motif);
      perform ecrire_journal('Poste ' || new.poste_code || ' libéré par ' || signature(auth.uid()) || ' (tenu par '
        || signature(new.profil_id) || ') : ' || new.liberation_motif, true);
    else
      perform ecrire_journal('Poste ' || new.poste_code || ' quitté par ' || signature(new.profil_id));
    end if;
  end if;
  return new;
end $$;
-- Feuille de route : axes et notes d'action. Lecture : comptes actifs. Écriture : chef de salle ou admin.
-- Aucune suppression : un axe s'archive, une note se clôt (« Faite » ou « Abandonnée »).

create table public.axes (
  id uuid primary key default gen_random_uuid(),
  titre text not null check (length(trim(titre)) between 3 and 200),
  responsable text not null default '' check (length(responsable) <= 80),
  echeance date,
  avancement int not null default 0 check (avancement between 0 and 100),
  archive boolean not null default false,
  cree_par uuid not null default auth.uid() references profils (id),
  cree_le timestamptz not null default now(),
  maj_le timestamptz not null default now()
);

create table public.notes (
  id uuid primary key default gen_random_uuid(),
  axe_id uuid references axes (id),
  texte text not null check (length(trim(texte)) between 3 and 1000),
  responsable text not null default '' check (length(responsable) <= 80),
  echeance date,
  haute boolean not null default false,
  statut text not null default 'Ouverte' check (statut in ('Ouverte', 'En cours', 'Faite', 'Abandonnée')),
  cree_par uuid not null default auth.uid() references profils (id),
  cree_le timestamptz not null default now(),
  maj_le timestamptz not null default now()
);

-- L'auteur et les dates sont posés par la base, jamais par le navigateur.
create function public.trace_feuille() returns trigger language plpgsql set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    new.cree_par := auth.uid(); new.cree_le := now();
  else
    new.cree_par := old.cree_par; new.cree_le := old.cree_le;
  end if;
  new.maj_le := now();
  return new;
end $$;
create trigger trace_axe before insert or update on axes for each row execute function trace_feuille();
create trigger trace_note before insert or update on notes for each row execute function trace_feuille();

alter table axes enable row level security;
alter table notes enable row level security;
grant select, insert, update on axes, notes to authenticated;

create policy lire on axes for select to authenticated using (est_actif());
create policy creer on axes for insert to authenticated with check (mon_role() in ('chef_de_salle', 'admin'));
create policy modifier on axes for update to authenticated
  using (mon_role() in ('chef_de_salle', 'admin')) with check (mon_role() in ('chef_de_salle', 'admin'));
create policy lire on notes for select to authenticated using (est_actif());
create policy creer on notes for insert to authenticated with check (mon_role() in ('chef_de_salle', 'admin'));
create policy modifier on notes for update to authenticated
  using (mon_role() in ('chef_de_salle', 'admin')) with check (mon_role() in ('chef_de_salle', 'admin'));

COMMIT;
