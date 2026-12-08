use std::collections::BTreeSet;

use centrium_crypto::{
    AlgId, ChainedSignature, HybridPublicKey, KeyEntry, SlhPublicKey, verify_chained, verify_slh,
};
use centrium_types::{
    Account, AccountId, AccountPolicy, GuardianApproval, MAX_GUARDIANS, Tx, TxSignature,
    create_account_pop_prehash,
};

use crate::error::StateError;
use crate::params::ChainParams;

/// Validates an [`AccountPolicy`] at account registration, key rotation, or self-migration.
pub fn validate_policy_for_registration(
    policy: &AccountPolicy,
    self_id: &AccountId,
    params: &ChainParams,
    require_hybrid_hot: bool,
) -> Result<(), StateError> {
    if require_hybrid_hot && !matches!(policy.hot, KeyEntry::Hybrid { .. }) {
        return Err(StateError::InvalidPolicy(
            "hot key must use Hybrid Ed25519 + ML-DSA-65".to_owned(),
        ));
    }
    if params.is_sunset(policy.hot.alg_id()) {
        return Err(StateError::TargetAlgorithmSunset(policy.hot.alg_id()));
    }
    policy
        .hot
        .validate_for_registration()
        .map_err(StateError::InvalidKeyRegistration)?;

    if policy.guardians.len() > MAX_GUARDIANS {
        return Err(StateError::InvalidPolicy(
            "guardians exceed MAX_GUARDIANS".to_owned(),
        ));
    }
    if usize::from(policy.guardian_threshold) > policy.guardians.len() {
        return Err(StateError::InvalidPolicy(
            "guardian_threshold exceeds guardians count".to_owned(),
        ));
    }

    let mut seen = BTreeSet::new();
    for guardian in &policy.guardians {
        if guardian == self_id {
            return Err(StateError::InvalidPolicy(
                "account cannot list itself as a guardian".to_owned(),
            ));
        }
        if !seen.insert(*guardian) {
            return Err(StateError::DuplicateGuardian(*guardian));
        }
    }

    Ok(())
}

/// Verifies a hot-key transaction signature against `hot` (`Hybrid` or post-migration `SlhDsa`).
pub fn verify_hot_signature(
    hot: &KeyEntry,
    tx: &Tx,
    signature: &TxSignature,
) -> Result<(), StateError> {
    let pk_hash = hot.pk_hash()?;
    match (hot, signature) {
        (KeyEntry::Hybrid { .. }, TxSignature::Hot(sig)) => {
            let pk = HybridPublicKey::try_from(hot)?;
            let prehash = tx.signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)?;
            verify_chained(&pk, &prehash, sig).map_err(|_| StateError::UnauthorizedSignature)
        }
        (KeyEntry::SlhDsa { pk_slh }, TxSignature::Recovery(sig)) => {
            let pk = SlhPublicKey::from_bytes(pk_slh)?;
            let prehash = tx.signing_prehash(AlgId::SlhDsaSha2_192s, &pk_hash)?;
            verify_slh(&pk, &prehash, sig).map_err(|_| StateError::UnauthorizedSignature)
        }
        _ => Err(StateError::UnauthorizedSignature),
    }
}

/// Verifies a cold `SLH-DSA-SHA2-192s` recovery signature (`Unfreeze`, `RotateKey`, `MigrateToSelf`).
pub fn verify_recovery_signature(
    recovery: &SlhPublicKey,
    tx: &Tx,
    signature: &TxSignature,
) -> Result<(), StateError> {
    let TxSignature::Recovery(sig) = signature else {
        return Err(StateError::UnauthorizedSignature);
    };
    let pk_hash = recovery.pk_hash()?;
    let prehash = tx.signing_prehash(AlgId::SlhDsaSha2_192s, &pk_hash)?;
    verify_slh(recovery, &prehash, sig).map_err(|_| StateError::UnauthorizedSignature)
}

/// Verifies threshold guardian approvals against `target_policy`.
pub fn verify_guardian_signatures(
    target_policy: &AccountPolicy,
    tx: &Tx,
    approvals: &[GuardianApproval],
    params: &ChainParams,
    load_account: impl Fn(&AccountId) -> Result<Option<Account>, StateError>,
) -> Result<(), StateError> {
    if target_policy.guardian_threshold == 0 {
        return Err(StateError::UnauthorizedSignature);
    }
    if approvals.len() < usize::from(target_policy.guardian_threshold) {
        return Err(StateError::InsufficientGuardianApprovals {
            required: target_policy.guardian_threshold,
            got: approvals.len(),
        });
    }

    let mut seen = BTreeSet::new();
    for approval in approvals {
        if !target_policy.guardians.contains(&approval.guardian) {
            return Err(StateError::InvalidGuardian(approval.guardian));
        }
        if !seen.insert(approval.guardian) {
            return Err(StateError::DuplicateGuardian(approval.guardian));
        }

        let guardian_acc = load_account(&approval.guardian)?
            .ok_or(StateError::AccountNotFound(approval.guardian))?;
        let alg = guardian_acc.policy.hot.alg_id();
        if params.is_sunset(alg) {
            return Err(StateError::AccountAlgorithmSunset(alg));
        }

        let pk = HybridPublicKey::try_from(&guardian_acc.policy.hot)
            .map_err(|_| StateError::UnauthorizedSignature)?;
        let pk_hash = guardian_acc.policy.hot.pk_hash()?;
        let prehash = tx.signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)?;
        verify_chained(&pk, &prehash, &approval.signature)
            .map_err(|_| StateError::UnauthorizedSignature)?;
    }

    Ok(())
}

/// Verifies the Proof-of-Possession signature carried inside `TxKind::CreateAccount`.
pub fn verify_create_account_pop(
    chain_id: u64,
    policy: &AccountPolicy,
    pop: &ChainedSignature,
) -> Result<(), StateError> {
    let pk = HybridPublicKey::try_from(&policy.hot)?;
    let prehash = create_account_pop_prehash(chain_id, policy)?;
    verify_chained(&pk, &prehash, pop).map_err(|_| StateError::UnauthorizedSignature)
}
