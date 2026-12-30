// Copyright © 2024-26 The Johns Hopkins Applied Physics Laboratory LLC.
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Affero General Public License,
// version 3, as published by the Free Software Foundation.  If you
// would like to purchase a commercial license for this software, please
// contact APL’s Tech Transfer at 240-592-0817 or
// techtransfer@jhuapl.edu.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public
// License along with this program.  If not, see
// <https://www.gnu.org/licenses/>.

//! Configuration objects.
//!
//! This module provides configuration objects for creating various
//! types in this crate.  Configuration objects support
//! serialization/deserialization through [`serde`], and are designed
//! specifically to be serialized and deserialized as YAML using
//! `yaml_serde`.

use std::time::Duration;

use constellation_channels::config::ThreadedNSNameCachesConfig;
use constellation_common::config::VersionRangeConfig;
#[cfg(feature = "standalone")]
use constellation_common::retry::Retry;
use constellation_common::version::VersionRange;
use constellation_component_common::config::DispatchLargeObjBusConfig;
use constellation_component_common::config::MulticastLargeObjBusConfig;
use serde::Deserialize;
use serde::Serialize;
use uuid::Uuid;

/// Configuration object for the peer component.
///
/// # YAML Format
///
/// The YAML format has the following fields:
///
/// - `clients`: A [`ClientsConfig`], giving the configuration for communication
///   with the clients.
///
/// - `processors:` A [`ProcessorConfig`], giving the configuration for
///   communication with the processors, and the mapping of transaction
///   processors to principals.
///
/// - `consensus`: A [`ConsensusConfig`], giving the configuration for
///   communication with the consensus nodes.
///
/// - `subscriptions-size-hint`: The expected maximum number of subscriptions
///   for a given client.
///
/// Additionally, the YAML format incorporates fields from a
/// [`PeerStateConfig`].
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "peer-config")]
#[serde(rename_all = "kebab-case")]
pub struct PeerConfig<
    ClientHash,
    ClientSessAuth,
    ClientMsgAuth,
    ClientProtoAuth,
    ClientUnix,
    ClientUDP,
    ClientIDs,
    ClientEpochs,
    ProcessorPrin,
    ProcessorsHash,
    ProcessorsSessAuth,
    ProcessorsMsgAuth,
    ProcessorsProtoAuth,
    ProcessorsUnix,
    ProcessorsUDP,
    ProcessorsIDs,
    ProcessorsEpochs,
    ConsensusPrin,
    ConsensusHash,
    ConsensusAuthN,
    ConsensusProtoAuthN,
    ConsensusUnix,
    ConsensusUDP,
    ConsensusIDs,
    ConsensusEpochs,
    ConsensusResolver,
    ConsensusMsgAuthN
> where
    ClientHash: Default,
    ClientUDP: Default,
    ClientUnix: Default,
    ClientIDs: Default,
    ClientEpochs: Default,
    ProcessorsHash: Default,
    ProcessorsUnix: Default,
    ProcessorsUDP: Default,
    ProcessorsIDs: Default,
    ProcessorsEpochs: Default,
    ConsensusUDP: Default,
    ConsensusUnix: Default,
    ConsensusIDs: Default,
    ConsensusHash: Default,
    ConsensusResolver: Default,
    ConsensusEpochs: Default {
    /// Configuration for incoming client connections.
    clients: ClientsConfig<
        ClientHash,
        ClientSessAuth,
        ClientMsgAuth,
        ClientProtoAuth,
        ClientUnix,
        ClientUDP,
        ClientIDs,
        ClientEpochs
    >,
    /// Configuration for processors.
    processors: ProcessorsConfig<
        ProcessorPrin,
        ProcessorsHash,
        ProcessorsSessAuth,
        ProcessorsMsgAuth,
        ProcessorsProtoAuth,
        ProcessorsUnix,
        ProcessorsUDP,
        ProcessorsIDs,
        ProcessorsEpochs
    >,
    /// Configuration for consensus.
    consensus: ConsensusConfig<
        ConsensusPrin,
        ConsensusHash,
        ConsensusAuthN,
        ConsensusProtoAuthN,
        ConsensusUnix,
        ConsensusUDP,
        ConsensusIDs,
        ConsensusResolver,
        ConsensusEpochs,
        ConsensusMsgAuthN
    >,
    /// Configuration for the peer state.
    #[serde(default)]
    #[serde(flatten)]
    state: PeerStateConfig,
    #[serde(default)]
    subscriptions_size_hint: Option<usize>
}

/// Configuration object for peer states.
///
/// # YAML Format
///
/// The YAML format has the following fields, all of which are optional:
///
/// - `tombstone-duration`: How long to keep tombstones for transactions.  These
///   will prevent the same operations from being executed multiple times.
///
/// - `transactions-size-hint`: The estimated maximum number of transactions
///   live at any point.
///
/// - `seals-size-hint`: The estimated maximum number of consensus seals
///   awaiting transactions at any point.
///
/// - `retry`: Retry configuration.
///
/// - `resubmit`: Retry configuration for resubmitting requests.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "peer-state-config")]
#[serde(rename_all = "kebab-case")]
#[serde(default)]
pub struct PeerStateConfig {
    #[serde(default = "PeerStateConfig::default_tombstone_duration")]
    tombstone_duration: Duration,
    #[serde(default)]
    transactions_size_hint: Option<usize>,
    #[serde(default)]
    seals_size_hint: Option<usize>,
    #[serde(default = "PeerStateConfig::default_retry")]
    retry: Retry,
    #[serde(default = "PeerStateConfig::default_resubmit")]
    resubmit: Retry
}

/// Configuration for a transaction class identifier.
///
/// This can be either a UUID or a text name.  Text names will be
/// turned into UUIDs according to the standard convention for doing
/// so.
///
/// # YAML Format
///
/// The YAML format has the following variants:
///
/// - `uuid`: A UUID.
///
/// - `name`: A string name.
#[derive(
    Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename = "class-id")]
#[serde(untagged)]
pub enum ClassIDConfig {
    /// A UUID identifying the service.
    ///
    /// This is the method used to transmit on the wire.
    UUID { uuid: Uuid },
    /// A string name identifying the service.
    ///
    /// This will be used to produce a v5 UUID for transmission on the
    /// wire.
    Name { name: String }
}

/// Configuration object for a transaction class.
///
/// # YAML Format
///
/// - `instances`: An array of instance numbers.
///
/// - `versions`: An array of version ranges.
///
/// Additionally, the YAML format directly incorporates a [`ClassIDConfig`].
///
/// ## Examples
///
/// The following shows an example with a name:
/// ```yaml
/// name: org.constellation.example
/// versions: ["*"]
/// ```
///
/// The following shows the equivalent example with a UUID:
/// ```yaml
/// uuid: 4f1644ec-26f8-5550-a89f-c8b6649daa1b
/// versions: ["*"]
/// ```
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "class")]
#[serde(rename_all = "kebab-case")]
pub struct ClassConfig {
    /// Name of the service.
    #[serde(flatten)]
    id: ClassIDConfig,
    /// Instances supported by this entry.
    #[serde(default = "ClassConfig::default_instances")]
    instances: Vec<usize>,
    /// Supported versions.
    versions: Vec<VersionRangeConfig>
}

/// Configuration object for a transaction processor.
///
/// # YAML Format
///
/// The YAML format contains the following fields:
///
/// - `classes`: An array of [`ClassConfig`]s representing transaction classes.
///
/// - `prin`: The principal that handles these transaction classes.
///
/// ## Example
///
/// The following shows a basic example:
/// ```yaml
/// principal: test-processor
/// classes:
///   - name: org.constellation.example
///     versions: ["*"]
/// ```
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "processor")]
#[serde(rename_all = "kebab-case")]
pub struct ProcessorConfig<Prin> {
    /// Services handled by this processor.
    classes: Vec<ClassConfig>,
    /// Principal associated with this processor
    principal: Prin
}

/// Configuration object for processor-to-transaction class mappings.
///
/// # YAML Format
///
/// The YAML format has one variant:
///
/// - `static`: A static mapping of transaction classes to principals,
///   represented by an array of [`ProcessorConfig`]s.
///
/// ## Example
///
/// The following shows a basic example:
/// ```yaml
/// static:
///   - principal: test-processor
///     classes:
///       - name: org.constellation.example
///         versions: ["*"]
/// ```
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
pub enum ProcessorClassesConfig<Prin> {
    Static {
        #[serde(rename = "static")]
        stat: Vec<ProcessorConfig<Prin>>
    }
}

/// Configuration object for transaction processors.
///
/// # YAML Format
///
/// The YAML format incorporates fields from a
/// [`DispatchLargeObjBusConfig`], which describes the dispatch bus
/// used for communications with processors, and a
/// [`ProcessorClassesConfig`], which describes the mapping to
/// transaction processors.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "processors-config")]
#[serde(rename_all = "kebab-case")]
pub struct ProcessorsConfig<
    Prin,
    Hash,
    SessAuth,
    MsgAuth,
    ProtoAuth,
    Unix,
    UDP,
    IDs,
    Epochs
> where
    Hash: Default,
    Unix: Default,
    UDP: Default,
    IDs: Default,
    Epochs: Default {
    /// Configuration for the dispatch comm subsystem.
    #[serde(flatten)]
    bus: DispatchLargeObjBusConfig<
        Hash,
        SessAuth,
        MsgAuth,
        ProtoAuth,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Epochs
    >,
    /// Processors for transaction classes.
    #[serde(flatten)]
    processors: ProcessorClassesConfig<Prin>
}

/// Configuration object for clients.
///
/// # YAML Format
///
/// The YAML format incorporates fields from a
/// [`DispatchLargeObjBusConfig`], which describes the dispatch bus
/// used for communication with clients.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "clients")]
#[serde(rename_all = "kebab-case")]
pub struct ClientsConfig<
    Hash,
    SessAuth,
    MsgAuth,
    ProtoAuth,
    Unix,
    UDP,
    IDs,
    Epochs
> where
    Hash: Default,
    UDP: Default,
    Unix: Default,
    IDs: Default,
    Epochs: Default {
    /// Configuration for the dispatch comm subsystem.
    #[serde(flatten)]
    bus: DispatchLargeObjBusConfig<
        Hash,
        SessAuth,
        MsgAuth,
        ProtoAuth,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Epochs
    >
}

/// Configuration object for consensus nodes.
///
/// # YAML Format
///
/// The YAML format incorporates fields from a
/// [`MulticastLargeObjBusConfig`], which describes the multicast bus
/// used for communication with consensus nodes.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "consensus")]
#[serde(rename_all = "kebab-case")]
pub struct ConsensusConfig<
    Prin,
    Hash,
    AuthN,
    ProtoAuthN,
    Unix,
    UDP,
    IDs,
    Resolver,
    Epochs,
    MsgAuthN
> where
    UDP: Default,
    Unix: Default,
    IDs: Default,
    Hash: Default,
    Resolver: Default,
    Epochs: Default {
    /// Configuration for the dispatch comm subsystem.
    #[serde(flatten)]
    multicast: MulticastLargeObjBusConfig<
        Prin,
        Hash,
        AuthN,
        ProtoAuthN,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Resolver,
        Epochs,
        MsgAuthN
    >
}

/// Top-level configuration object for a standalone peer component.
///
/// # YAML Format
///
/// The YAML format has the following fields:
///
/// - `name-caches`: A [`ThreadedNSNameCachesConfig`] for the name caches.
///
/// Additionally, the YAML format incorporates fields from a
/// [`PeerConfig`], giving the configuration for the peer component.
#[cfg(feature = "standalone")]
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename = "peer-config")]
#[serde(rename_all = "kebab-case")]
pub struct StandaloneConfig<
    ClientHash,
    ClientSessAuth,
    ClientMsgAuth,
    ClientProtoAuth,
    ClientUnix,
    ClientUDP,
    ClientIDs,
    ClientEpochs,
    ProcessorPrin,
    ProcessorsHash,
    ProcessorsSessAuth,
    ProcessorsMsgAuth,
    ProcessorsProtoAuth,
    ProcessorsUnix,
    ProcessorsUDP,
    ProcessorsIDs,
    ProcessorsEpochs,
    ConsensusPrin,
    ConsensusHash,
    ConsensusAuthN,
    ConsensusProtoAuthN,
    ConsensusUnix,
    ConsensusUDP,
    ConsensusIDs,
    ConsensusEpochs,
    ConsensusResolver,
    ConsensusMsgAuthN
> where
    ClientHash: Default,
    ClientUDP: Default,
    ClientUnix: Default,
    ClientIDs: Default,
    ClientEpochs: Default,
    ProcessorsHash: Default,
    ProcessorsUnix: Default,
    ProcessorsUDP: Default,
    ProcessorsIDs: Default,
    ProcessorsEpochs: Default,
    ConsensusUDP: Default,
    ConsensusUnix: Default,
    ConsensusIDs: Default,
    ConsensusHash: Default,
    ConsensusResolver: Default,
    ConsensusEpochs: Default {
    /// Name cache configuration.
    #[serde(default)]
    name_caches: ThreadedNSNameCachesConfig,
    /// Configuration for incoming client connections.
    #[serde(flatten)]
    peer: PeerConfig<
        ClientHash,
        ClientSessAuth,
        ClientMsgAuth,
        ClientProtoAuth,
        ClientUnix,
        ClientUDP,
        ClientIDs,
        ClientEpochs,
        ProcessorPrin,
        ProcessorsHash,
        ProcessorsSessAuth,
        ProcessorsMsgAuth,
        ProcessorsProtoAuth,
        ProcessorsUnix,
        ProcessorsUDP,
        ProcessorsIDs,
        ProcessorsEpochs,
        ConsensusPrin,
        ConsensusHash,
        ConsensusAuthN,
        ConsensusProtoAuthN,
        ConsensusUnix,
        ConsensusUDP,
        ConsensusIDs,
        ConsensusEpochs,
        ConsensusResolver,
        ConsensusMsgAuthN
    >
}

impl Default for PeerStateConfig {
    #[inline]
    fn default() -> Self {
        PeerStateConfig {
            tombstone_duration: PeerStateConfig::default_tombstone_duration(),
            transactions_size_hint: None,
            seals_size_hint: None,
            retry: PeerStateConfig::default_retry(),
            resubmit: PeerStateConfig::default_resubmit()
        }
    }
}

impl PeerStateConfig {
    /// Create a `PeerStateConfig` from its components
    ///
    /// # Parameters
    ///
    /// - `tombstone-duration`: How long to keep tombstones for transactions.
    ///   These will prevent the same operations from being executed multiple
    ///   times.
    ///
    /// - `transactions-size-hint`: The estimated maximum number of transactions
    ///   live at any point.
    ///
    /// - `seals-size-hint`: The estimated maximum number of consensus seals
    ///   awaiting transactions at any point.
    ///
    /// - `retry`: Retry configuration.
    ///
    /// - `resubmit`: Retry configuration for resubmitting requests.
    #[inline]
    pub fn new(
        tombstone_duration: Duration,
        transactions_size_hint: Option<usize>,
        seals_size_hint: Option<usize>,
        retry: Retry,
        resubmit: Retry
    ) -> Self {
        PeerStateConfig {
            tombstone_duration: tombstone_duration,
            transactions_size_hint: transactions_size_hint,
            seals_size_hint: seals_size_hint,
            resubmit: resubmit,
            retry: retry
        }
    }

    /// Get the duration for tombstones for transactions.
    #[inline]
    pub fn tombstone_duration(&self) -> Duration {
        self.tombstone_duration
    }

    /// Decompose this `PeerStateConfig` into its components
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. How long to keep tombstones for transactions.
    ///
    /// 1. The estimated maximum number of transactions live at any point.
    ///
    /// 1. The estimated maximum number of consensus seals awaiting transactions
    ///    at any point.
    ///
    /// 1. Retry configuration.
    ///
    /// 1. Retry configuration for resubmitting requests.
    #[inline]
    pub fn take(
        self
    ) -> (Duration, Option<usize>, Option<usize>, Retry, Retry) {
        (
            self.tombstone_duration,
            self.transactions_size_hint,
            self.seals_size_hint,
            self.retry,
            self.resubmit
        )
    }

    fn default_tombstone_duration() -> Duration {
        Duration::from_secs(30)
    }

    fn default_retry() -> Retry {
        Retry::TERRESTRIAL_NETWORK_DEFAULT.clone()
    }

    fn default_resubmit() -> Retry {
        Retry::TERRESTRIAL_NETWORK_RESUBMIT_DEFAULT.clone()
    }
}

impl From<ClassIDConfig> for Uuid {
    #[inline]
    fn from(val: ClassIDConfig) -> Uuid {
        match val {
            ClassIDConfig::UUID { uuid } => uuid,
            ClassIDConfig::Name { name } => {
                Uuid::new_v5(&Uuid::NAMESPACE_DNS, name.as_bytes())
            }
        }
    }
}

impl ClassConfig {
    /// Create a `ClassConfig` from its components.
    ///
    /// # Type Parameters
    ///
    /// - `I`: [`Iterator`] over instance numbers.
    ///
    /// - `J`: [`Iterator`] over version ranges.
    ///
    /// # Parameters
    ///
    /// - `id`: The transaction class ID.
    ///
    /// - `instances`: The set of instance numbers.
    ///
    /// - `versions`: The set of version ranges.
    pub fn new<I, J>(
        id: ClassIDConfig,
        instances: I,
        versions: J
    ) -> Self
    where
        I: Iterator<Item = usize>,
        J: Iterator<Item = VersionRange> {
        let versions = versions.map(VersionRangeConfig::from).collect();
        let instances = instances.collect();

        ClassConfig {
            versions: versions,
            instances: instances,
            id: id
        }
    }

    /// Get the class ID configuration.
    #[inline]
    pub fn id(&self) -> &ClassIDConfig {
        &self.id
    }

    /// Get the set of instance numbers.
    #[inline]
    pub fn instances(&self) -> &[usize] {
        &self.instances
    }

    /// Get the set of version ranges.
    #[inline]
    pub fn versions(&self) -> &[VersionRangeConfig] {
        &self.versions
    }

    /// Decompose this `ClassConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The transaction class ID.
    ///
    /// 1. The set of instance numbers.
    ///
    /// 1. The set of version ranges.
    #[inline]
    pub fn take(self) -> (ClassIDConfig, Vec<usize>, Vec<VersionRangeConfig>) {
        (self.id, self.instances, self.versions)
    }

    fn default_instances() -> Vec<usize> {
        vec![0]
    }
}

impl<Prin> ProcessorConfig<Prin> {
    /// Create a `ProcessorConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `principal`: The principal for the transaction processor.
    ///
    /// - `classes`: The transaction classes handled by this processor.
    pub fn new(
        principal: Prin,
        classes: Vec<ClassConfig>
    ) -> Self {
        ProcessorConfig {
            classes: classes,
            principal: principal
        }
    }

    /// Get the principal for the transaction processor.
    #[inline]
    pub fn principal(&self) -> &Prin {
        &self.principal
    }

    /// Get the transaction classes handled by this processor.
    #[inline]
    pub fn classes(&self) -> &[ClassConfig] {
        &self.classes
    }

    /// Decompose this `ProcessorConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The principal for the transaction processor.
    ///
    /// 1. The transaction classes handled by this processor.
    #[inline]
    pub fn take(self) -> (Prin, Vec<ClassConfig>) {
        (self.principal, self.classes)
    }
}

impl<
    ClientHash,
    ClientSessAuth,
    ClientMsgAuth,
    ClientProtoAuth,
    ClientUnix,
    ClientUDP,
    ClientIDs,
    ClientEpochs,
    ProcessorsPrin,
    ProcessorsHash,
    ProcessorsSessAuth,
    ProcessorsMsgAuth,
    ProcessorsProtoAuth,
    ProcessorsUnix,
    ProcessorsUDP,
    ProcessorsIDs,
    ProcessorsEpochs,
    ConsensusPrin,
    ConsensusHash,
    ConsensusAuthN,
    ConsensusProtoAuthN,
    ConsensusUnix,
    ConsensusUDP,
    ConsensusIDs,
    ConsensusEpochs,
    ConsensusResolver,
    ConsensusMsgAuthN
>
    PeerConfig<
        ClientHash,
        ClientSessAuth,
        ClientMsgAuth,
        ClientProtoAuth,
        ClientUnix,
        ClientUDP,
        ClientIDs,
        ClientEpochs,
        ProcessorsPrin,
        ProcessorsHash,
        ProcessorsSessAuth,
        ProcessorsMsgAuth,
        ProcessorsProtoAuth,
        ProcessorsUnix,
        ProcessorsUDP,
        ProcessorsIDs,
        ProcessorsEpochs,
        ConsensusPrin,
        ConsensusHash,
        ConsensusAuthN,
        ConsensusProtoAuthN,
        ConsensusUnix,
        ConsensusUDP,
        ConsensusIDs,
        ConsensusEpochs,
        ConsensusResolver,
        ConsensusMsgAuthN
    >
where
    ClientHash: Default,
    ClientUDP: Default,
    ClientUnix: Default,
    ClientIDs: Default,
    ClientEpochs: Default,
    ProcessorsHash: Default,
    ProcessorsUnix: Default,
    ProcessorsUDP: Default,
    ProcessorsIDs: Default,
    ProcessorsEpochs: Default,
    ConsensusUDP: Default,
    ConsensusUnix: Default,
    ConsensusIDs: Default,
    ConsensusHash: Default,
    ConsensusResolver: Default,
    ConsensusEpochs: Default
{
    /// Create a `PeerConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `clients`: Configuration for communications with the clients.
    ///
    /// - `processors`: Configuration for communications with the processors,
    ///   and mapping of processors to transaction classes.
    ///
    /// - `consensus`: Configuration for communications with the consensus
    ///   nodes.
    ///
    /// - `state`: Configuration for the peer state.
    ///
    /// - `subscriptions_size_hint`: Expected maximum number of subscriptions
    ///   for a client.
    #[inline]
    pub fn new(
        clients: ClientsConfig<
            ClientHash,
            ClientSessAuth,
            ClientMsgAuth,
            ClientProtoAuth,
            ClientUnix,
            ClientUDP,
            ClientIDs,
            ClientEpochs
        >,
        processors: ProcessorsConfig<
            ProcessorsPrin,
            ProcessorsHash,
            ProcessorsSessAuth,
            ProcessorsMsgAuth,
            ProcessorsProtoAuth,
            ProcessorsUnix,
            ProcessorsUDP,
            ProcessorsIDs,
            ProcessorsEpochs
        >,
        consensus: ConsensusConfig<
            ConsensusPrin,
            ConsensusHash,
            ConsensusAuthN,
            ConsensusProtoAuthN,
            ConsensusUnix,
            ConsensusUDP,
            ConsensusIDs,
            ConsensusResolver,
            ConsensusEpochs,
            ConsensusMsgAuthN
        >,
        state: PeerStateConfig,
        subscriptions_size_hint: Option<usize>
    ) -> Self {
        PeerConfig {
            subscriptions_size_hint: subscriptions_size_hint,
            processors: processors,
            consensus: consensus,
            clients: clients,
            state: state
        }
    }

    /// Get th configuration for communications with the clients.
    #[inline]
    pub fn clients(
        &self
    ) -> &ClientsConfig<
        ClientHash,
        ClientSessAuth,
        ClientMsgAuth,
        ClientProtoAuth,
        ClientUnix,
        ClientUDP,
        ClientIDs,
        ClientEpochs
    > {
        &self.clients
    }

    /// Get the configuration for communications with the processors,
    /// and mapping of processors to transaction classes.
    #[inline]
    pub fn processors(
        &self
    ) -> &ProcessorsConfig<
        ProcessorsPrin,
        ProcessorsHash,
        ProcessorsSessAuth,
        ProcessorsMsgAuth,
        ProcessorsProtoAuth,
        ProcessorsUnix,
        ProcessorsUDP,
        ProcessorsIDs,
        ProcessorsEpochs
    > {
        &self.processors
    }

    /// Get the configuration for communications with the consensus nodes.
    #[inline]
    pub fn consensus(
        &self
    ) -> &ConsensusConfig<
        ConsensusPrin,
        ConsensusHash,
        ConsensusAuthN,
        ConsensusProtoAuthN,
        ConsensusUnix,
        ConsensusUDP,
        ConsensusIDs,
        ConsensusResolver,
        ConsensusEpochs,
        ConsensusMsgAuthN
    > {
        &self.consensus
    }

    /// Get the configuration for the peer state.
    #[inline]
    pub fn state(&self) -> &PeerStateConfig {
        &self.state
    }

    /// Decompose this `PeerConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. Configuration for communications with the clients.
    ///
    /// 1. Configuration for communications with the processors, and mapping of
    ///    processors to transaction classes.
    ///
    /// 1. Configuration for communications with the consensus nodes.
    ///
    /// 1. Configuration for the peer state.
    ///
    /// 1. Size hint for the number of live subscriptions.
    #[inline]
    pub fn take(
        self
    ) -> (
        ClientsConfig<
            ClientHash,
            ClientSessAuth,
            ClientMsgAuth,
            ClientProtoAuth,
            ClientUnix,
            ClientUDP,
            ClientIDs,
            ClientEpochs
        >,
        ProcessorsConfig<
            ProcessorsPrin,
            ProcessorsHash,
            ProcessorsSessAuth,
            ProcessorsMsgAuth,
            ProcessorsProtoAuth,
            ProcessorsUnix,
            ProcessorsUDP,
            ProcessorsIDs,
            ProcessorsEpochs
        >,
        ConsensusConfig<
            ConsensusPrin,
            ConsensusHash,
            ConsensusAuthN,
            ConsensusProtoAuthN,
            ConsensusUnix,
            ConsensusUDP,
            ConsensusIDs,
            ConsensusResolver,
            ConsensusEpochs,
            ConsensusMsgAuthN
        >,
        PeerStateConfig,
        Option<usize>
    ) {
        (
            self.clients,
            self.processors,
            self.consensus,
            self.state,
            self.subscriptions_size_hint
        )
    }
}

impl<Prin, Hash, AuthN, ProtoAuthN, Unix, UDP, IDs, Resolver, Epochs, MsgAuthN>
    ConsensusConfig<
        Prin,
        Hash,
        AuthN,
        ProtoAuthN,
        Unix,
        UDP,
        IDs,
        Resolver,
        Epochs,
        MsgAuthN
    >
where
    UDP: Default,
    Unix: Default,
    IDs: Default,
    Hash: Default,
    Resolver: Default,
    Epochs: Default
{
    /// Create a `ConsensusConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `multicast`: Configuration for the bus for communication with
    ///   consensus nodes.
    #[inline]
    pub fn new(
        multicast: MulticastLargeObjBusConfig<
            Prin,
            Hash,
            AuthN,
            ProtoAuthN,
            Unix,
            UDP,
            (),
            (),
            IDs,
            Resolver,
            Epochs,
            MsgAuthN
        >
    ) -> Self {
        ConsensusConfig {
            multicast: multicast
        }
    }

    /// Get the bus configuration for communication with the consensus nodes.
    #[inline]
    pub fn multicast(
        &self
    ) -> &MulticastLargeObjBusConfig<
        Prin,
        Hash,
        AuthN,
        ProtoAuthN,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Resolver,
        Epochs,
        MsgAuthN
    > {
        &self.multicast
    }

    /// Decompose this `ConsensusConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a [`MulticastLargeObjBusConfig`].
    #[inline]
    pub fn take(
        self
    ) -> MulticastLargeObjBusConfig<
        Prin,
        Hash,
        AuthN,
        ProtoAuthN,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Resolver,
        Epochs,
        MsgAuthN
    > {
        self.multicast
    }
}

impl<Hash, SessAuth, MsgAuth, ProtoAuth, Unix, UDP, IDs, Epochs>
    ClientsConfig<Hash, SessAuth, MsgAuth, ProtoAuth, Unix, UDP, IDs, Epochs>
where
    Hash: Default,
    UDP: Default,
    Unix: Default,
    IDs: Default,
    Epochs: Default
{
    /// Create a `ClientsConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `bus`: Configuration for the bus for communication with clients.
    #[inline]
    pub fn new(
        bus: DispatchLargeObjBusConfig<
            Hash,
            SessAuth,
            MsgAuth,
            ProtoAuth,
            Unix,
            UDP,
            (),
            (),
            IDs,
            Epochs
        >
    ) -> Self {
        ClientsConfig { bus: bus }
    }

    /// Configuration for the bus for communication with clients.
    #[inline]
    pub fn bus(
        &self
    ) -> &DispatchLargeObjBusConfig<
        Hash,
        SessAuth,
        MsgAuth,
        ProtoAuth,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Epochs
    > {
        &self.bus
    }

    /// Decompose this `ClientsConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a [`DispatchLargeObjBusConfig`].
    #[inline]
    pub fn take(
        self
    ) -> DispatchLargeObjBusConfig<
        Hash,
        SessAuth,
        MsgAuth,
        ProtoAuth,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Epochs
    > {
        self.bus
    }
}

impl<Prin, Hash, SessAuth, MsgAuth, ProtoAuth, Unix, UDP, IDs, Epochs>
    ProcessorsConfig<
        Prin,
        Hash,
        SessAuth,
        MsgAuth,
        ProtoAuth,
        Unix,
        UDP,
        IDs,
        Epochs
    >
where
    Hash: Default,
    Unix: Default,
    UDP: Default,
    IDs: Default,
    Epochs: Default
{
    /// Create a `ProcessorsConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `bus`: Configuration for the bus for communication with processors.
    ///
    /// - `processors`: Mapping of processors to transaction classes.
    #[inline]
    pub fn new(
        bus: DispatchLargeObjBusConfig<
            Hash,
            SessAuth,
            MsgAuth,
            ProtoAuth,
            Unix,
            UDP,
            (),
            (),
            IDs,
            Epochs
        >,
        processors: ProcessorClassesConfig<Prin>
    ) -> Self {
        ProcessorsConfig {
            processors: processors,
            bus: bus
        }
    }

    /// Configuration for the bus for communication with processors.
    #[inline]
    pub fn bus(
        &self
    ) -> &DispatchLargeObjBusConfig<
        Hash,
        SessAuth,
        MsgAuth,
        ProtoAuth,
        Unix,
        UDP,
        (),
        (),
        IDs,
        Epochs
    > {
        &self.bus
    }

    /// Get the mapping of processors to transaction classes.
    #[inline]
    pub fn processors(&self) -> &ProcessorClassesConfig<Prin> {
        &self.processors
    }

    /// Decompose this `ProcessorsConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. Configuration for the bus for communication with processors.
    ///
    /// 1. Mapping of processors to transaction classes.
    #[inline]
    pub fn take(
        self
    ) -> (
        DispatchLargeObjBusConfig<
            Hash,
            SessAuth,
            MsgAuth,
            ProtoAuth,
            Unix,
            UDP,
            (),
            (),
            IDs,
            Epochs
        >,
        ProcessorClassesConfig<Prin>
    ) {
        (self.bus, self.processors)
    }
}

#[cfg(feature = "standalone")]
impl<
    ClientHash,
    ClientSessAuth,
    ClientMsgAuth,
    ClientProtoAuth,
    ClientUnix,
    ClientUDP,
    ClientIDs,
    ClientEpochs,
    ProcessorPrin,
    ProcessorsHash,
    ProcessorsSessAuth,
    ProcessorsMsgAuth,
    ProcessorsProtoAuth,
    ProcessorsUnix,
    ProcessorsUDP,
    ProcessorsIDs,
    ProcessorsEpochs,
    ConsensusPrin,
    ConsensusHash,
    ConsensusAuthN,
    ConsensusProtoAuthN,
    ConsensusUnix,
    ConsensusUDP,
    ConsensusIDs,
    ConsensusEpochs,
    ConsensusResolver,
    ConsensusMsgAuthN
>
    StandaloneConfig<
        ClientHash,
        ClientSessAuth,
        ClientMsgAuth,
        ClientProtoAuth,
        ClientUnix,
        ClientUDP,
        ClientIDs,
        ClientEpochs,
        ProcessorPrin,
        ProcessorsHash,
        ProcessorsSessAuth,
        ProcessorsMsgAuth,
        ProcessorsProtoAuth,
        ProcessorsUnix,
        ProcessorsUDP,
        ProcessorsIDs,
        ProcessorsEpochs,
        ConsensusPrin,
        ConsensusHash,
        ConsensusAuthN,
        ConsensusProtoAuthN,
        ConsensusUnix,
        ConsensusUDP,
        ConsensusIDs,
        ConsensusEpochs,
        ConsensusResolver,
        ConsensusMsgAuthN
    >
where
    ClientHash: Default,
    ClientUDP: Default,
    ClientUnix: Default,
    ClientIDs: Default,
    ClientEpochs: Default,
    ProcessorsHash: Default,
    ProcessorsUnix: Default,
    ProcessorsUDP: Default,
    ProcessorsIDs: Default,
    ProcessorsEpochs: Default,
    ConsensusUDP: Default,
    ConsensusUnix: Default,
    ConsensusIDs: Default,
    ConsensusHash: Default,
    ConsensusResolver: Default,
    ConsensusEpochs: Default
{
    /// Create a `StandalonePeerConfig` from its components.
    ///
    /// # Parameters
    ///
    /// - `name_caches`: The configuration for the name caches.
    ///
    /// - `peer`: The configuration for the peer component.
    #[inline]
    pub fn new(
        name_caches: ThreadedNSNameCachesConfig,
        peer: PeerConfig<
            ClientHash,
            ClientSessAuth,
            ClientMsgAuth,
            ClientProtoAuth,
            ClientUnix,
            ClientUDP,
            ClientIDs,
            ClientEpochs,
            ProcessorPrin,
            ProcessorsHash,
            ProcessorsSessAuth,
            ProcessorsMsgAuth,
            ProcessorsProtoAuth,
            ProcessorsUnix,
            ProcessorsUDP,
            ProcessorsIDs,
            ProcessorsEpochs,
            ConsensusPrin,
            ConsensusHash,
            ConsensusAuthN,
            ConsensusProtoAuthN,
            ConsensusUnix,
            ConsensusUDP,
            ConsensusIDs,
            ConsensusEpochs,
            ConsensusResolver,
            ConsensusMsgAuthN
        >
    ) -> Self {
        StandaloneConfig {
            name_caches: name_caches,
            peer: peer
        }
    }

    /// Get the configuration for the name caches.
    #[inline]
    pub fn name_caches(&self) -> &ThreadedNSNameCachesConfig {
        &self.name_caches
    }

    /// Get the configuration for the peer component.
    #[inline]
    pub fn peer(
        &self
    ) -> &PeerConfig<
        ClientHash,
        ClientSessAuth,
        ClientMsgAuth,
        ClientProtoAuth,
        ClientUnix,
        ClientUDP,
        ClientIDs,
        ClientEpochs,
        ProcessorPrin,
        ProcessorsHash,
        ProcessorsSessAuth,
        ProcessorsMsgAuth,
        ProcessorsProtoAuth,
        ProcessorsUnix,
        ProcessorsUDP,
        ProcessorsIDs,
        ProcessorsEpochs,
        ConsensusPrin,
        ConsensusHash,
        ConsensusAuthN,
        ConsensusProtoAuthN,
        ConsensusUnix,
        ConsensusUDP,
        ConsensusIDs,
        ConsensusEpochs,
        ConsensusResolver,
        ConsensusMsgAuthN
    > {
        &self.peer
    }

    /// Decompose this `StandalonePeerConfig` into its components.
    ///
    /// # Return Value
    ///
    /// Returns a tuple consisting of the following:
    ///
    /// 1. The configuration for the name caches.
    ///
    /// 1. The configuration for the peer component.
    #[inline]
    pub fn take(
        self
    ) -> (
        ThreadedNSNameCachesConfig,
        PeerConfig<
            ClientHash,
            ClientSessAuth,
            ClientMsgAuth,
            ClientProtoAuth,
            ClientUnix,
            ClientUDP,
            ClientIDs,
            ClientEpochs,
            ProcessorPrin,
            ProcessorsHash,
            ProcessorsSessAuth,
            ProcessorsMsgAuth,
            ProcessorsProtoAuth,
            ProcessorsUnix,
            ProcessorsUDP,
            ProcessorsIDs,
            ProcessorsEpochs,
            ConsensusPrin,
            ConsensusHash,
            ConsensusAuthN,
            ConsensusProtoAuthN,
            ConsensusUnix,
            ConsensusUDP,
            ConsensusIDs,
            ConsensusEpochs,
            ConsensusResolver,
            ConsensusMsgAuthN
        >
    ) {
        (self.name_caches, self.peer)
    }
}

#[cfg(test)]
use std::convert::TryFrom;

#[cfg(test)]
use uuid::uuid;

#[test]
fn test_class_id_uuid() {
    let yaml = concat!("uuid: 67e55044-10b1-426f-9247-bb680e5fe0c8");
    let expected = ClassIDConfig::UUID {
        uuid: uuid!("67e55044-10b1-426f-9247-bb680e5fe0c8")
    };
    let actual = yaml_serde::from_str(yaml).unwrap();

    assert_eq!(expected, actual)
}

#[test]
fn test_class_id_name() {
    let yaml = concat!("name: org.constellation.test");
    let expected = ClassIDConfig::Name {
        name: String::from("org.constellation.test")
    };
    let actual = yaml_serde::from_str(yaml).unwrap();

    assert_eq!(expected, actual)
}

#[test]
fn test_class_config_no_instances() {
    let version =
        VersionRangeConfig::try_from("<=1").expect("Expected success");
    let yaml = concat!(
        "name: org.constellation.test\n",
        "versions:\n",
        "  - \"<=1\"\n"
    );
    let expected = ClassConfig {
        id: ClassIDConfig::Name {
            name: String::from("org.constellation.test")
        },
        instances: vec![0],
        versions: vec![version]
    };
    let actual = yaml_serde::from_str(yaml).unwrap();

    assert_eq!(expected, actual)
}

#[test]
fn test_class_config_instances() {
    let version =
        VersionRangeConfig::try_from("<=1").expect("Expected success");
    let yaml = concat!(
        "name: org.constellation.test\n",
        "instances:\n",
        "  - 0\n",
        "  - 1\n",
        "versions:\n",
        "  - \"<=1\"\n"
    );
    let expected = ClassConfig {
        id: ClassIDConfig::Name {
            name: String::from("org.constellation.test")
        },
        instances: vec![0, 1],
        versions: vec![version]
    };
    let actual = yaml_serde::from_str(yaml).unwrap();

    assert_eq!(expected, actual)
}

#[test]
fn test_processor_config() {
    let version =
        VersionRangeConfig::try_from("<=1").expect("Expected success");
    let yaml = concat!(
        "principal: test-principal\n",
        "classes:\n",
        "  - name: org.constellation.test\n",
        "    instances:\n",
        "      - 0\n",
        "      - 1\n",
        "    versions:\n",
        "      - \"<=1\"\n"
    );
    let expected = ProcessorConfig {
        principal: "test-principal",
        classes: vec![ClassConfig {
            id: ClassIDConfig::Name {
                name: String::from("org.constellation.test")
            },
            instances: vec![0, 1],
            versions: vec![version]
        }]
    };
    let actual = yaml_serde::from_str(yaml).unwrap();

    assert_eq!(expected, actual)
}

#[test]
fn test_static_processor_configs() {
    let version = VersionRangeConfig::try_from("*").expect("Expected success");
    let yaml = concat!(
        "static:\n",
        "  - principal: test-processor\n",
        "    classes:\n",
        "      - name: org.constellation.test\n",
        "        versions:\n",
        "          - \"*\"\n"
    );
    let expected = ProcessorClassesConfig::Static {
        stat: vec![ProcessorConfig {
            principal: "test-processor",
            classes: vec![ClassConfig {
                id: ClassIDConfig::Name {
                    name: String::from("org.constellation.test")
                },
                instances: vec![0],
                versions: vec![version]
            }]
        }]
    };
    let actual = yaml_serde::from_str(yaml).unwrap();

    assert_eq!(expected, actual)
}
