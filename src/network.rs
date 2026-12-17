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

pub fn network_type_label(net: NetworkType) -> &'static str {
    match net {
        NetworkType::Main => "mainnet",
        NetworkType::Test => "testnet",
        NetworkType::Regtest => "regtest",
    }
}

impl Parameters for CliNetwork {
    fn network_type(&self) -> NetworkType {
        match self {
            CliNetwork::Mainnet => NetworkType::Main,
            CliNetwork::Testnet => NetworkType::Test,
            CliNetwork::Regtest => NetworkType::Regtest,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        match self {
            CliNetwork::Mainnet => MAIN_NETWORK.activation_height(nu),
            CliNetwork::Testnet => TEST_NETWORK.activation_height(nu),
            CliNetwork::Regtest => match nu {
                NetworkUpgrade::Overwinter
                | NetworkUpgrade::Sapling
                | NetworkUpgrade::Blossom
                | NetworkUpgrade::Heartwood
                | NetworkUpgrade::Canopy => Some(BlockHeight::from_u32(1)),
                NetworkUpgrade::Nu5
                | NetworkUpgrade::Nu6
                | NetworkUpgrade::Nu6_1
                | NetworkUpgrade::Nu6_2
                | NetworkUpgrade::Nu6_3 => Some(BlockHeight::from_u32(2)),
                NetworkUpgrade::Nu7 | NetworkUpgrade::Nu8 => None,
            },
        }
    }
}
