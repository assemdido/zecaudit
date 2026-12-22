use clap::ValueEnum;
use zcash_protocol::consensus::{
    BlockHeight, MAIN_NETWORK, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

impl CliNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            CliNetwork::Mainnet => "mainnet",
            CliNetwork::Testnet => "testnet",
            CliNetwork::Regtest => "regtest",
        }
    }
}

/// Configurable consensus activation heights for local Regtest stacks.
/// Defaults match the supported local Z3 Regtest environment (Sapling/Canopy at 1,
/// NU5/NU6.3 Ironwood at 2, NU7/NU8 inactive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegtestActivationHeights {
    pub sapling: u32,
    pub canopy: u32,
    pub nu5: u32,
    pub nu6_3: u32,
    pub nu7: Option<u32>,
    pub nu8: Option<u32>,
}

impl Default for RegtestActivationHeights {
    fn default() -> Self {
        Self {
            sapling: 1,
            canopy: 1,
            nu5: 2,
            nu6_3: 2,
            nu7: None,
            nu8: None,
        }
    }
}

impl RegtestActivationHeights {
    #[cfg(test)]
    pub fn is_default(self) -> bool {
        self == Self::default()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.sapling == 0 {
            return Err(
                "--regtest-sapling-activation-height must be at least 1 (got 0)".to_string(),
            );
        }
        if self.canopy < self.sapling {
            return Err(format!(
                "--regtest-canopy-activation-height ({}) must be >= --regtest-sapling-activation-height ({})",
                self.canopy, self.sapling
            ));
        }
        if self.nu5 < self.canopy {
            return Err(format!(
                "--regtest-nu5-activation-height ({}) must be >= --regtest-canopy-activation-height ({})",
                self.nu5, self.canopy
            ));
        }
        if self.nu6_3 < self.nu5 {
            return Err(format!(
                "--regtest-nu6-3-activation-height ({}) must be >= --regtest-nu5-activation-height ({})",
                self.nu6_3, self.nu5
            ));
        }
        if let Some(nu7) = self.nu7
            && nu7 < self.nu6_3
        {
            return Err(format!(
                "regtest NU7 activation height ({nu7}) must be >= --regtest-nu6-3-activation-height ({})",
                self.nu6_3
            ));
        }
        if let Some(nu8) = self.nu8 {
            let floor = self.nu7.unwrap_or(self.nu6_3);
            if self.nu7.is_none() {
                return Err(format!(
                    "regtest NU8 activation height ({nu8}) requires NU7 activation height to be configured"
                ));
            }
            if nu8 < floor {
                return Err(format!(
                    "regtest NU8 activation height ({nu8}) must be >= regtest NU7 activation height ({floor})"
                ));
            }
        }
        Ok(())
    }
}

/// Consensus parameters bundling `CliNetwork` with optional Regtest activation overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkParams {
    pub network: CliNetwork,
    pub regtest_activations: RegtestActivationHeights,
}

impl NetworkParams {
    pub fn default_for(network: CliNetwork) -> Self {
        Self {
            network,
            regtest_activations: RegtestActivationHeights::default(),
        }
    }

    pub fn new(network: CliNetwork, regtest_activations: RegtestActivationHeights) -> Self {
        Self {
            network,
            regtest_activations,
        }
    }
}

impl Parameters for NetworkParams {
    fn network_type(&self) -> NetworkType {
        match self.network {
            CliNetwork::Mainnet => NetworkType::Main,
            CliNetwork::Testnet => NetworkType::Test,
            CliNetwork::Regtest => NetworkType::Regtest,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self.network {
            CliNetwork::Mainnet => MAIN_NETWORK.activation_height(nu),
            CliNetwork::Testnet => TEST_NETWORK.activation_height(nu),
            CliNetwork::Regtest => match nu {
                NetworkUpgrade::Overwinter
                | NetworkUpgrade::Sapling
                | NetworkUpgrade::Blossom
                | NetworkUpgrade::Heartwood => {
                    Some(BlockHeight::from_u32(self.regtest_activations.sapling))
                }
                NetworkUpgrade::Canopy => {
                    Some(BlockHeight::from_u32(self.regtest_activations.canopy))
                }
                NetworkUpgrade::Nu5
                | NetworkUpgrade::Nu6
                | NetworkUpgrade::Nu6_1
                | NetworkUpgrade::Nu6_2 => {
                    Some(BlockHeight::from_u32(self.regtest_activations.nu5))
                }
                NetworkUpgrade::Nu6_3 => {
                    Some(BlockHeight::from_u32(self.regtest_activations.nu6_3))
                }
                NetworkUpgrade::Nu7 => self.regtest_activations.nu7.map(BlockHeight::from_u32),
                NetworkUpgrade::Nu8 => self.regtest_activations.nu8.map(BlockHeight::from_u32),
            },
        }
    }
}

pub fn network_type_label(net: NetworkType) -> &'static str {
    match net {
        NetworkType::Main => "mainnet",
        NetworkType::Test => "testnet",
        NetworkType::Regtest => "regtest",
    }
}

impl Parameters for CliNetwork {
    fn network_type(&self) -> NetworkType {
        NetworkParams::default_for(*self).network_type()
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        NetworkParams::default_for(*self).activation_height(nu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_protocol::consensus::BranchId;

    #[test]
    fn issue15_regtest_activation_heights_configurable_and_validated() {
        let def = RegtestActivationHeights::default();
        assert!(def.is_default());
        assert!(def.validate().is_ok());

        let custom = RegtestActivationHeights {
            sapling: 10,
            canopy: 20,
            nu5: 30,
            nu6_3: 40,
            nu7: None,
            nu8: None,
        };
        assert!(!custom.is_default());
        assert!(custom.validate().is_ok());

        let params = NetworkParams::new(CliNetwork::Regtest, custom);
        assert_eq!(
            params.activation_height(NetworkUpgrade::Sapling),
            Some(BlockHeight::from_u32(10))
        );
        assert_eq!(
            params.activation_height(NetworkUpgrade::Canopy),
            Some(BlockHeight::from_u32(20))
        );
        assert_eq!(
            params.activation_height(NetworkUpgrade::Nu5),
            Some(BlockHeight::from_u32(30))
        );
        assert_eq!(
            params.activation_height(NetworkUpgrade::Nu6_3),
            Some(BlockHeight::from_u32(40))
        );
        assert_eq!(
            BranchId::for_height(&params, BlockHeight::from_u32(19)),
            BranchId::Heartwood
        );
        assert_eq!(
            BranchId::for_height(&params, BlockHeight::from_u32(20)),
            BranchId::Canopy
        );
        assert_eq!(
            BranchId::for_height(&params, BlockHeight::from_u32(39)),
            BranchId::Nu6_2
        );
        assert_eq!(
            BranchId::for_height(&params, BlockHeight::from_u32(40)),
            BranchId::Nu6_3
        );

        assert!(
            RegtestActivationHeights { sapling: 0, ..def }
                .validate()
                .unwrap_err()
                .contains("--regtest-sapling-activation-height")
        );
        assert!(
            RegtestActivationHeights {
                sapling: 10,
                canopy: 9,
                nu5: 10,
                nu6_3: 10,
                ..def
            }
            .validate()
            .unwrap_err()
            .contains("--regtest-canopy-activation-height")
        );
        assert!(
            RegtestActivationHeights {
                sapling: 10,
                canopy: 10,
                nu5: 9,
                nu6_3: 10,
                ..def
            }
            .validate()
            .unwrap_err()
            .contains("--regtest-nu5-activation-height")
        );
        assert!(
            RegtestActivationHeights {
                sapling: 10,
                canopy: 10,
                nu5: 20,
                nu6_3: 19,
                ..def
            }
            .validate()
            .unwrap_err()
            .contains("--regtest-nu6-3-activation-height")
        );
    }
}
