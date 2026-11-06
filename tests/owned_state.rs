#![cfg(not(target_arch = "wasm32"))]

#[macro_use]
extern crate amplify;
#[macro_use]
extern crate strict_types;

mod utils;

use std::collections::BTreeSet;

use amplify::confinement::Confined;
use bp::seals::{Anchor, TxoSeal, WTxoSeal};
use bp::{LockTime, Tx};
use commit_verify::{Digest, DigestExt, Sha256};
use hypersonic::{CallParams, CellAddr};
use rgb::{
    take_last_known_resolvable_boundary_phase_stats, Contract, CoreParams, NamedState, Outpoint,
    Pile, PileSession,
};
use rgb_persist_fs::{PileFs, StockFs};
use rgbcore::{ContractApi, RgbSealDef};
use single_use_seals::SealWitness;
use strict_encoding::{vname, StrictDumb};

use crate::utils::setup;

#[test]
fn checked_pile_defaults_preserve_positions_and_filter_wrong_auth() {
    let name = "CheckedPileDefaults";
    let mut contract = setup(name);
    let cell = *contract.full_state().raw.owned.keys().next().unwrap();
    let relations = contract.op_seals(cell.opid, 2);
    let own = relations.defines[&cell.pos];
    let other_pos = 1 - cell.pos;
    let foreign = relations.defines[&other_pos];
    assert_ne!(own.auth_token(), foreign.auth_token());
    let path = std::path::PathBuf::from(format!("tests/data/{name}.contract"));
    drop(contract);
    let mut pile = PileFs::<TxoSeal>::load(path).unwrap();
    let mut session = pile.session();
    assert_eq!(session.seal_checked(cell, own.auth_token()), Some(own));
    assert_eq!(session.seal_checked(cell, foreign.auth_token()), None);
    assert_eq!(session.seals_for_checked([(cell, own.auth_token())]), vec![(cell, own)]);
    assert!(session
        .seals_for_checked([(cell, foreign.auth_token())])
        .is_empty());
    let auths = [relations.defines[&0].auth_token(), relations.defines[&1].auth_token()];
    assert_eq!(session.seals_checked(cell.opid, &auths), relations.defines);
    let sparse = session.seals_checked(cell.opid, &[auths[1], auths[1]]);
    assert_eq!(sparse.len(), 1);
    assert_eq!(sparse.get(&1), relations.defines.get(&1));
    assert!(session.seals_for_checked([]).is_empty());
}

#[test]
fn cold_contract_rejects_poisoned_external_definition_and_resolved_caches() {
    let name = "CheckedExternalCaches";
    let mut contract = setup(name);
    let cells = contract
        .full_state()
        .raw
        .owned
        .keys()
        .copied()
        .collect::<Vec<_>>();
    let resolved = contract.known_resolved_seals();
    let (cell, own) = resolved
        .iter()
        .copied()
        .find(|(addr, _)| !cells.contains(addr))
        .unwrap();
    let (other, foreign) = resolved
        .iter()
        .copied()
        .find(|(_, seal)| *seal != own)
        .unwrap();
    let foreign_definition = contract.op_seals(other.opid, other.pos + 1).defines[&other.pos];
    assert_ne!(own, foreign);
    let path = std::path::PathBuf::from(format!("tests/data/{name}.contract"));
    drop(contract);
    let mut contract = Contract::<StockFs, PileFs<TxoSeal>>::load(path.clone(), path).unwrap();
    contract.extend_external_seal_definitions([(cell, foreign_definition)]);
    contract.extend_external_resolved_seals([(cell, foreign)]);
    assert_eq!(contract.known_seal(cell), Some(own));
    assert_eq!(contract.known_seal(cell), Some(own));
    let absent = CellAddr::new(cell.opid, u16::MAX);
    contract.extend_external_seal_definitions([(absent, foreign_definition)]);
    contract.extend_external_resolved_seals([(absent, foreign)]);
    assert_eq!(contract.known_seal(absent), None);
    let resolved = contract.known_resolved_seals();
    assert!(!cells.contains(&cell));
    assert!(resolved.contains(&(cell, own)), "the historical spent cell must remain resolvable");
}

/// `owned_seals()` is the batched, status-free replacement for deriving seal membership out of
/// `state()`; the two must agree cell-for-cell on both direct (external-outpoint) and
/// witness-relative seal definitions.
#[test]
fn owned_seals_matches_state() {
    let mut contract = setup("OwnedSeals");

    // The fixture produces witness-relative seals only; append one more transfer whose outputs
    // mix a direct (external-outpoint) seal with a witness-relative one so both `to_src()`
    // branches are exercised.
    let prev = contract
        .full_state()
        .main
        .owned
        .get("amount")
        .unwrap()
        .keys()
        .copied()
        .collect::<Vec<_>>();

    let mut noise_engine = Sha256::new();
    noise_engine.input_raw(b"owned-seals");
    let direct = WTxoSeal::no_fallback(Outpoint::strict_dumb(), noise_engine.clone(), 1);
    let relative = WTxoSeal::vout_no_fallback(1u32.into(), noise_engine, 2);

    let mut params = CallParams {
        core: CoreParams { method: vname!("transfer"), global: none!(), owned: none!() },
        using: none!(),
        reading: none!(),
    };
    params.using.insert(prev[0], None);
    params.using.insert(prev[1], None);
    let seals = small_bmap![0 => direct, 1 => relative];
    params
        .core
        .owned
        .push(NamedState::new_unlocked("amount", seals[&0].auth_token(), 90u64));
    params
        .core
        .owned
        .push(NamedState::new_unlocked("amount", seals[&1].auth_token(), 90u64));
    let op = contract.call(params, seals).unwrap();
    let tx = Tx {
        version: default!(),
        inputs: Confined::from_checked(vec![]),
        outputs: Confined::from_checked(vec![]),
        lock_time: LockTime::from_consensus_u32(u16::MAX as u32),
    };
    contract.apply_witness(op.opid(), SealWitness::new(tx, Anchor::strict_dumb()));

    let cells = contract.full_state().main.owned[&vname!("amount")]
        .keys()
        .copied()
        .collect::<Vec<_>>();
    let mut expected_entries =
        contract.resolved_owned_state_entries_for_cells(&vname!("amount"), cells);
    let actual = contract.state();
    let mut actual_entries = actual.owned[&vname!("amount")].clone();
    expected_entries.sort_by_key(|entry| (entry.addr, entry.assignment.seal));
    actual_entries.sort_by_key(|entry| (entry.addr, entry.assignment.seal));
    assert_eq!(
        actual_entries, expected_entries,
        "full state must preserve cells, data, resolved seals and ancestor statuses"
    );
    let expected = actual
        .owned
        .values()
        .flatten()
        .map(|state| state.assignment.seal)
        .collect::<BTreeSet<TxoSeal>>();
    let got = contract
        .owned_seals()
        .into_iter()
        .collect::<BTreeSet<TxoSeal>>();

    assert!(!got.is_empty());
    assert_eq!(got, expected);
}

/// The combined receiver-boundary traversal must be exactly equivalent to the established
/// two-call path, while the established API must continue filtering arbitrary non-member cells.
#[test]
fn known_resolvable_boundary_matches_membership_checked_path() {
    let mut contract = setup("KnownResolvableBoundary");

    // Add an operation whose complete output set uses direct seals. The setup fixture uses only
    // witness-relative tentative seals, which are intentionally excluded from a stable receiver
    // boundary until mined.
    let prev = contract
        .full_state()
        .main
        .owned
        .get("amount")
        .unwrap()
        .keys()
        .copied()
        .collect::<Vec<_>>();
    let mut noise_engine = Sha256::new();
    noise_engine.input_raw(b"known-resolvable-boundary");
    let first = WTxoSeal::no_fallback(Outpoint::strict_dumb(), noise_engine.clone(), 1);
    let second = WTxoSeal::no_fallback(Outpoint::strict_dumb(), noise_engine, 2);
    let mut params = CallParams {
        core: CoreParams { method: vname!("transfer"), global: none!(), owned: none!() },
        using: none!(),
        reading: none!(),
    };
    params.using.insert(prev[0], None);
    params.using.insert(prev[1], None);
    let seals = small_bmap![0 => first, 1 => second];
    params
        .core
        .owned
        .push(NamedState::new_unlocked("amount", seals[&0].auth_token(), 90u64));
    params
        .core
        .owned
        .push(NamedState::new_unlocked("amount", seals[&1].auth_token(), 90u64));
    let op = contract.call(params, seals).unwrap();
    let tx = Tx {
        version: default!(),
        inputs: Confined::from_checked(vec![]),
        outputs: Confined::from_checked(vec![]),
        lock_time: LockTime::from_consensus_u32(u16::MAX as u32),
    };
    contract.apply_witness(op.opid(), SealWitness::new(tx, Anchor::strict_dumb()));

    let expected_cells = contract.known_resolvable_seal_cells();
    let expected_opids = contract.boundary_opids_for_known_cells(expected_cells.iter().copied());
    let _ = take_last_known_resolvable_boundary_phase_stats();
    let boundary = contract.known_resolvable_boundary();
    let phase_stats = take_last_known_resolvable_boundary_phase_stats();

    assert!(!expected_opids.is_empty());
    assert!(phase_stats.recorded);
    assert_eq!(phase_stats.boundary_cells, boundary.cells.len());
    assert_eq!(phase_stats.boundary_opids, boundary.opids.len());
    assert_eq!(phase_stats.operation_output_counts, contract.operation_output_counts().len());
    assert_eq!(
        take_last_known_resolvable_boundary_phase_stats(),
        Default::default(),
        "taking request-local boundary stats must clear the previous traversal"
    );
    assert_eq!(
        boundary.cells.into_iter().collect::<BTreeSet<_>>(),
        expected_cells.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(
        boundary.opids.into_iter().collect::<BTreeSet<_>>(),
        expected_opids.iter().copied().collect::<BTreeSet<_>>()
    );

    let known_opid = expected_cells
        .first()
        .expect("fixture must contain a known seal cell")
        .opid;
    let unknown = CellAddr { opid: known_opid, pos: u16::MAX };
    let with_unknown =
        contract.boundary_opids_for_known_cells(expected_cells.iter().copied().chain([unknown]));
    assert_eq!(
        with_unknown.into_iter().collect::<BTreeSet<_>>(),
        expected_opids.into_iter().collect::<BTreeSet<_>>()
    );
}

/// The auth token returned with a cell's value is the one the cell commits to: it matches the
/// definition of the seal the auth-checked state reports for that cell, and it is the same token
/// the raw state holds. A caller attributing the value to a seal it learned elsewhere compares
/// against it.
#[test]
fn raw_owned_state_cell_is_returned_with_the_auth_it_commits_to() {
    let contract = setup("OwnedCellAuth");

    let cells = contract
        .full_state()
        .raw
        .owned
        .iter()
        .map(|(addr, cell)| (*addr, cell.auth))
        .collect::<Vec<_>>();
    assert!(!cells.is_empty());

    for (addr, auth) in &cells {
        let (returned_auth, name, value) = contract
            .raw_owned_state_cell_with_auth(*addr)
            .expect("every raw owned cell of the fixture converts through the default API");
        assert_eq!(returned_auth, *auth);
        assert_eq!(contract.raw_owned_state_cell(*addr), Some((name, value)));
    }

    // Tokens are per cell: another cell's token is not this cell's.
    let (first_addr, first_auth) = cells[0];
    let foreign = cells
        .iter()
        .find(|(addr, auth)| *addr != first_addr && *auth != first_auth)
        .expect("the fixture has cells with distinct auth tokens");
    let (returned_auth, ..) = contract.raw_owned_state_cell_with_auth(first_addr).unwrap();
    assert_ne!(returned_auth, foreign.1);

    assert!(contract
        .raw_owned_state_cell_with_auth(CellAddr::new(
            strict_encoding::StrictDumb::strict_dumb(),
            0
        ))
        .is_none());
}

#[test]
fn full_state_retains_seals_across_multiple_checked_batches() {
    use std::convert::Infallible;
    use std::fs;
    use std::path::PathBuf;

    use rgb::{Assignment, CreateParams, Issuer};

    let issuer = Issuer::load("tests/data/Test.issuer", |_, _, _| -> Result<_, Infallible> {
        unreachable!()
    })
    .unwrap();
    let mut params = CreateParams::new_bitcoin_testnet(issuer.codex_id(), "Test");
    for _ in 0..300 {
        params.push_owned_unlocked(
            "amount",
            Assignment::new_internal(Outpoint::strict_dumb(), 100u64),
        );
    }
    let path = PathBuf::from("tests/data/FullStateCheckedBatches.contract");
    if path.exists() {
        fs::remove_dir_all(&path).unwrap();
    }
    fs::create_dir_all(&path).unwrap();
    let mut noise = Sha256::new();
    noise.input_raw(b"full-state-checked-batches");
    let contract =
        Contract::<StockFs, PileFs<TxoSeal>>::issue(issuer, params.transform(noise), |_| {
            Ok(path.clone())
        })
        .unwrap();
    drop(contract);
    let mut contract = Contract::<StockFs, PileFs<TxoSeal>>::load(path.clone(), path).unwrap();
    let cells = contract.full_state().main.owned[&vname!("amount")]
        .keys()
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(cells.len(), 300);
    let mut expected = contract.resolved_owned_state_entries_for_cells(&vname!("amount"), cells);
    let mut actual = contract.state().owned.remove(&vname!("amount")).unwrap();
    expected.sort_by_key(|entry| (entry.addr, entry.assignment.seal));
    actual.sort_by_key(|entry| (entry.addr, entry.assignment.seal));
    assert_eq!(actual.len(), 300);
    assert_eq!(actual, expected);
}
