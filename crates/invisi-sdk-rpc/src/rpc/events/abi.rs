//! Decode the wire arguments against the same generated types as receipt reads.
//! Integer strings (including narrow widths) and tuple keys are exact.
use super::*;
use crate::protocol::{
    BroadcasterRegistry as Broadcaster, IInvisiCore as Abi, InvisiAddressRegistry as Registry,
    InvisiCore as Core,
};
use alloy_primitives::{Bytes, U256};
use alloy_sol_types::SolEvent;

trait Argument: Sized {
    fn parse_arg(v: &Value) -> Result<Self>;
}
fn argument<T: Argument>(v: &Value) -> Result<T> {
    T::parse_arg(v)
}
impl<T: Argument> Argument for Vec<T> {
    fn parse_arg(v: &Value) -> Result<Self> {
        v.as_array()
            .ok_or(Error::Invalid("compact ABI array required"))?
            .iter()
            .map(argument)
            .collect()
    }
}
impl Argument for B256 {
    fn parse_arg(v: &Value) -> Result<Self> {
        Ok(hash(v)?)
    }
}
impl Argument for Address {
    fn parse_arg(v: &Value) -> Result<Self> {
        Ok(address(v)?)
    }
}
impl Argument for Bytes {
    fn parse_arg(v: &Value) -> Result<Self> {
        Ok(bytes(v, 0, MAX_PAGE_BYTES)?.into())
    }
}
impl Argument for String {
    fn parse_arg(v: &Value) -> Result<Self> {
        v.as_str()
            .map(str::to_owned)
            .ok_or(Error::Invalid("compact string required"))
    }
}
impl Argument for bool {
    fn parse_arg(v: &Value) -> Result<Self> {
        v.as_bool()
            .ok_or(Error::Invalid("compact boolean required"))
    }
}
impl Argument for U256 {
    fn parse_arg(v: &Value) -> Result<Self> {
        Ok(decimal(v)?)
    }
}
macro_rules! integers {
    ($($ty:ty),+) => { $(
        impl Argument for $ty {
            fn parse_arg(v: &Value) -> Result<Self> {
                Self::try_from(decimal(v)?).map_err(|_| Error::Invalid("compact integer overflow"))
            }
        }
    )+ };
}
integers!(u8, u32, u64, u128);

macro_rules! fields {
    ($value:expr, $contract:ident::$ty:ident { $($field:ident),* }) => {{
        let args = $value.as_object().ok_or(Error::Invalid("compact argument object required"))?;
        let keys: &[&str] = &[$(stringify!($field)),*];
        if args.len() != keys.len() || !keys.iter().all(|key| args.contains_key(*key)) {
            return Err(Error::Invalid("unexpected compact ABI fields"));
        }
        $contract::$ty { $($field: argument(&args[stringify!($field)])?),* }
    }};
}
macro_rules! tuples {
    ($($ty:ident { $($field:ident),* }),+) => { $(
        impl Argument for Abi::$ty {
            fn parse_arg(v: &Value) -> Result<Self> {
                Ok(fields!(v, Abi::$ty { $($field),* }))
            }
        }
    )+ };
}
tuples!(
    Delivery { ciphertext, clue },
    InputSource { treeId, merkleRoot },
    CreditPayer { payer, amount },
    CreditGrantRef {
        payerIndex,
        grantId
    },
    CreditDrawState {
        sources,
        payers,
        grantRefs,
        nullifiers,
        creditCommitments,
        recoveryAmounts
    },
    UpdateCreditParams {
        token,
        owner,
        source,
        nullifier,
        creditCommitment,
        grantId,
        deadline,
        feeRecipient,
        feeAmount
    }
);

/// Generate exactly the topics and data consumed by the existing protocol decoder.
/// This is indexed discovery material. It does not establish transaction inclusion.
pub(super) fn decode(
    deployment: &ProtocolDeployment,
    height: u64,
    change: &EventChange,
) -> Result<CanonicalLog> {
    macro_rules! events {
        ($contract:ident, $($event:ident { $($field:ident),* }),+ $(,)?) => {
            match change.name.as_str() {
                $(stringify!($event) =>
                    fields!(&change.args, $contract::$event { $($field),* }).encode_log_data(),)+
                _ => return Err(Error::Invalid("unknown compact event for emitter")),
            }
        };
    }
    let active = |c: &ContractDeployment| c.address == change.emitter && c.from_block <= height;
    let encoded = if active(&deployment.protocol) {
        events!(
            Core,
            BroadcasterFee {
                token,
                recipient,
                amount
            },
            BroadcasterFeeWithdrawn {
                token,
                recipient,
                amount
            },
            CircuitPauseUpdated { paused },
            CommitmentsInserted {
                treeId,
                startLeafIndex,
                commitments
            },
            CreditCreated {
                token,
                owner,
                outputTreeId,
                grantId,
                creditCommitment,
                leafIndex,
                deliveries,
                deadline,
                feeRecipient,
                feeAmount
            },
            CreditDraw {
                token,
                outputTreeId,
                noteCommitment,
                noteLeafIndex,
                totalAmount,
                deadline,
                feeRecipient,
                feeAmount,
                delivery
            },
            CreditRevoked {
                owner,
                token,
                grantId,
                feeRecipient,
                feeAmount
            },
            CreditStateTransition {
                outputTreeId,
                noteCommitment,
                state,
                creditLeafIndices,
                creditDeliveries
            },
            CreditUpdated {
                owner,
                outputTreeId,
                params,
                leafIndex,
                deliveries
            },
            EIP712DomainChanged {},
            NonceInvalidated { signer, newNonce },
            NoteOperation {
                operationId,
                token,
                kind,
                outputCount,
                deadline,
                feeRecipient,
                feeAmount
            },
            NoteOutputs {
                operationId,
                treeId,
                startLeafIndex,
                packedDeliveries
            },
            NoteStateTransition {
                operationId,
                sources,
                nullifiers
            },
            OwnershipTransferStarted {
                previousOwner,
                newOwner
            },
            OwnershipTransferred {
                previousOwner,
                newOwner
            },
            Paused { account },
            PublicDeposit {
                operationId,
                token,
                payer,
                amount
            },
            PublicWithdrawal {
                operationId,
                token,
                recipient,
                amount
            },
            TransactAggregated {
                proofHash,
                operationIds
            },
            TreeCreated { treeId },
            Unpaused { account },
        )
    } else if deployment.registry.as_ref().is_some_and(active) {
        events!(
            Registry,
            EIP712DomainChanged {},
            ReceivingKeysSet {
                walletIdentity,
                viewingPublicKey,
                clueKey,
                nextNonce
            },
        )
    } else if deployment.broadcaster_registry.as_ref().is_some_and(active) {
        events!(
            Broadcaster,
            AvailabilitySet { operator, enabled },
            BroadcasterSet {
                operator,
                endpoint,
                metadataURI,
                quoteSigner,
                feeRecipient
            },
        )
    } else {
        return Err(Error::Invalid("unknown or inactive compact event emitter"));
    };
    Ok(CanonicalLog {
        address: change.emitter,
        log_index: change.log_index,
        topics: encoded.topics().to_vec(),
        data: encoded.data.to_vec(),
    })
}
