//! Consensus parameters that follow the chain the node reports.
//!
//! zakura's transaction builder picks the consensus branch from
//! `BranchId::for_height(params, target_height)`. The crate's built-in tables
//! cannot be the only authority for NU7: Valar's NU7 staging chains use their
//! own activation tables (Common 4.0 carries the public testnet 4,465,026 and
//! mainnet 3,543,405 heights). The node knows which branch it is on, and the
//! wallet already reads it (GetLightdInfo) and passes it as the expected
//! branch id - so NU7 is treated as active at `target_height` exactly when the
//! node says so, and everything else comes from the base parameters.
//!
//! Only NU7 is moved. Every other report leaves the base table alone, so the
//! builders' own fail-closed guards (placeholder id, no Ironwood pool, bound
//! branch != the node's) keep refusing exactly as before.

use zcash_protocol::consensus::{BlockHeight, NetworkType, NetworkUpgrade, Parameters};

/// NU6.3 "Ironwood" (active on mainnet since height 3,428,143).
pub const NU6_3_BRANCH_ID: u32 = 0x37a5_165b;
/// NU7 (ZIP 259, active on mainnet since height 3,543,405).
pub const NU7_BRANCH_ID: u32 = 0x7719_0ad9;
/// NU8 (mainnet 3,685,000; testnet 4,726,000; also learned dynamically for staging chains).
pub const NU8_BRANCH_ID: u32 = 0x42e1_3092;

/// Default expiry delta (blocks) before NU7 (ZIP 203), and from NU7 on
/// (ZIP 218 raises it to 120 alongside the move to 25-second blocks; NU8 keeps
/// 25-second blocks).
pub const EXPIRY_DELTA_PRE_NU7: u32 = 40;
pub const EXPIRY_DELTA_NU7: u32 = 120;

/// Default expiry delta (blocks) for a transaction built on `branch_id`.
pub fn default_expiry_delta(branch_id: u32) -> u32 {
    if branch_id == NU7_BRANCH_ID || branch_id == NU8_BRANCH_ID {
        EXPIRY_DELTA_NU7
    } else {
        EXPIRY_DELTA_PRE_NU7
    }
}

/// Expiry height for a transaction built at `target_height` on `branch_id`.
pub fn expiry_height(branch_id: u32, target_height: u32) -> BlockHeight {
    BlockHeight::from(target_height.saturating_add(default_expiry_delta(branch_id)))
}

#[derive(Clone, Copy, Debug)]
pub struct NodeParams<P> {
    base: P,
    nu7: Option<BlockHeight>,
    nu8: Option<BlockHeight>,
}

impl<P: Parameters> NodeParams<P> {
    /// Parameters for building at `target_height` on the chain whose branch
    /// the node reports as `node_branch_id`.
    ///
    /// Allowlisted and forward-only:
    /// - When the node reports NU7, NU7 counts as active from the base table's
    ///   height or `target_height`, whichever is lower.
    /// - When the node reports NU8, NU8 counts as active at `target_height`
    ///   only when `target_height` strictly follows NU7's activation height.
    /// - Every other branch report leaves the compiled table untouched, so the
    ///   builders' mismatch guard refuses unknown or rolled-back branches.
    pub fn new(base: P, node_branch_id: u32, target_height: u32) -> Self {
        let base_nu7 = base.activation_height(NetworkUpgrade::Nu7);
        let base_nu8 = base.activation_height(NetworkUpgrade::Nu8);
        let target = BlockHeight::from(target_height);
        let nu7 = if node_branch_id == NU7_BRANCH_ID {
            Some(base_nu7.map_or(target, |h| h.min(target)))
        } else {
            base_nu7
        };
        let nu8 = if node_branch_id == NU8_BRANCH_ID {
            match (base_nu8, base_nu7) {
                (Some(h), Some(nu7_h)) if target > nu7_h => Some(h.min(target)),
                (None, Some(nu7_h)) if target > nu7_h => Some(target),
                _ => base_nu8,
            }
        } else {
            base_nu8
        };
        Self { base, nu7, nu8 }
    }
}

impl<P: Parameters> Parameters for NodeParams<P> {
    fn network_type(&self) -> NetworkType {
        self.base.network_type()
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match nu {
            NetworkUpgrade::Nu7 => self.nu7,
            NetworkUpgrade::Nu8 => self.nu8,
            other => self.base.activation_height(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_protocol::consensus::{BranchId, MainNetwork, TestNetwork};

    fn branch<P: Parameters>(p: &P, h: u32) -> u32 {
        BranchId::for_height(p, BlockHeight::from(h)).into()
    }

    #[test]
    fn node_reporting_nu7_makes_the_builder_bind_nu7() {
        // staging-chain height, below public testnet's NU7 activation
        let p = NodeParams::new(TestNetwork, NU7_BRANCH_ID, 4_430_000);
        assert_eq!(branch(&p, 4_430_000), NU7_BRANCH_ID);
        let p = NodeParams::new(MainNetwork, NU7_BRANCH_ID, 3_600_000);
        assert_eq!(branch(&p, 3_600_000), NU7_BRANCH_ID);
    }

    #[test]
    fn node_reporting_nu6_3_keeps_nu6_3() {
        let p = NodeParams::new(MainNetwork, NU6_3_BRANCH_ID, 3_500_000);
        assert_eq!(branch(&p, 3_500_000), NU6_3_BRANCH_ID);
    }

    #[test]
    fn other_reports_leave_the_table_alone() {
        // NodeParams only ever moves NU7; the builders' guards refuse these
        // by comparing the bound branch with the node's.
        for id in [0xc8e7_1055, 0xdead_beef, 0xffff_ffff] {
            let p = NodeParams::new(MainNetwork, id, 3_500_000);
            assert_eq!(branch(&p, 3_500_000), NU6_3_BRANCH_ID);
        }
    }

    #[test]
    fn node_on_nu6_3_past_the_tables_nu7_still_binds_nu7() {
        // The table wins, so the bound branch (NU7) differs from the node's
        // (NU6.3) and the builders' mismatch guard refuses.
        let h = 4_465_026; // testnet NU7
        let p = NodeParams::new(TestNetwork, NU6_3_BRANCH_ID, h + 10);
        assert_eq!(branch(&p, h + 10), NU7_BRANCH_ID);
    }

    #[test]
    fn node_reporting_nu8_past_nu7_makes_the_builder_bind_nu8() {
        let main_nu7 = u32::from(MainNetwork.activation_height(NetworkUpgrade::Nu7).unwrap());
        let p = NodeParams::new(MainNetwork, NU8_BRANCH_ID, main_nu7 + 1);
        assert_eq!(branch(&p, main_nu7 + 1), NU8_BRANCH_ID);

        let test_nu7 = u32::from(TestNetwork.activation_height(NetworkUpgrade::Nu7).unwrap());
        let p = NodeParams::new(TestNetwork, NU8_BRANCH_ID, test_nu7 + 1);
        assert_eq!(branch(&p, test_nu7 + 1), NU8_BRANCH_ID);
    }

    #[test]
    fn node_reporting_nu8_at_or_before_nu7_is_not_activated_forward_only() {
        let main_nu7 = u32::from(MainNetwork.activation_height(NetworkUpgrade::Nu7).unwrap());
        for h in [main_nu7 - 1, main_nu7] {
            let p = NodeParams::new(MainNetwork, NU8_BRANCH_ID, h);
            assert_ne!(branch(&p, h), NU8_BRANCH_ID);
        }
        let test_nu7 = u32::from(TestNetwork.activation_height(NetworkUpgrade::Nu7).unwrap());
        let p = NodeParams::new(TestNetwork, NU8_BRANCH_ID, test_nu7);
        assert_eq!(branch(&p, test_nu7), NU7_BRANCH_ID);
    }

    #[test]
    fn expiry_delta_follows_the_branch() {
        assert_eq!(u32::from(expiry_height(NU8_BRANCH_ID, 100)), 220);
        assert_eq!(u32::from(expiry_height(NU7_BRANCH_ID, 100)), 220);
        assert_eq!(u32::from(expiry_height(NU6_3_BRANCH_ID, 100)), 140);
        assert_eq!(default_expiry_delta(NU8_BRANCH_ID), EXPIRY_DELTA_NU7);
        assert_eq!(default_expiry_delta(NU7_BRANCH_ID), EXPIRY_DELTA_NU7);
        assert_eq!(
            EXPIRY_DELTA_PRE_NU7,
            crate::LEGACY_PCZT_EXPIRY_DELTA,
            "pre-NU7 default is the legacy delta"
        );
    }
}
