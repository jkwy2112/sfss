"""Multi-zone authorization primitives, not yet wired into the v1 HTTP API.

The repository adapter must supply current records under the same transaction
that commits a release or authorizes a download. These functions do not provide
database locking, authenticate certificates, or verify stored file contents.
"""
from dataclasses import dataclass
from typing import FrozenSet, Optional


class ZoneAccessDenied(Exception):
    """An operation has no valid authorization in this zone context."""


@dataclass(frozen=True)
class Zone:
    id: str
    enabled: bool = True


@dataclass(frozen=True)
class Gateway:
    id: str
    zone_id: str
    certificate_identity: str
    enabled: bool = True


@dataclass(frozen=True)
class Principal:
    id: str
    session_zone_id: str
    enabled: bool = True
    kind: str = 'human'
    token_channel_ids: FrozenSet[str] = frozenset()
    token_actions: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class Channel:
    id: str
    source_zone_id: str
    destination_zone_id: str
    enabled: bool = True


@dataclass(frozen=True)
class ChannelGrant:
    principal_id: str
    channel_id: str
    actions: FrozenSet[str]


@dataclass(frozen=True)
class PolicyVersion:
    id: str
    channel_id: str
    required_scanners: FrozenSet[str]
    approval_required: bool


@dataclass(frozen=True)
class Transfer:
    id: str
    owner_id: str
    channel_id: str
    source_zone_id: str
    destination_zone_id: str
    policy_id: str
    sha256: str
    state: str
    expires_at: int


@dataclass(frozen=True)
class ScanEvidence:
    transfer_id: str
    sha256: str
    policy_id: str
    passed_scanners: FrozenSet[str]
    integrity_verified: bool


@dataclass(frozen=True)
class Approval:
    transfer_id: str
    sha256: str
    destination_zone_id: str
    policy_id: str
    approver_id: str
    decision: str


def _require(condition: bool, reason: str):
    if not condition:
        raise ZoneAccessDenied(reason)


def gateway_zone(*, verified_certificate_identity: str, gateway: Gateway,
                 zone: Zone) -> str:
    """Map an already mTLS-verified identity, never a browser header, to a zone."""
    _require(bool(verified_certificate_identity) and bool(gateway.id) and bool(zone.id)
             and gateway.enabled and zone.enabled
             and gateway.certificate_identity == verified_certificate_identity
             and gateway.zone_id == zone.id, 'gateway unavailable or identity mismatch')
    return zone.id


def _channel(channel: Channel, source: Zone, destination: Zone):
    _require(bool(channel.id) and bool(source.id) and bool(destination.id)
             and source.enabled and destination.enabled and channel.enabled
             and source.id != destination.id
             and channel.source_zone_id == source.id
             and channel.destination_zone_id == destination.id, 'channel unavailable')


def _grant(principal: Principal, grant: ChannelGrant, channel: Channel, action: str):
    _require(bool(principal.id) and principal.enabled
             and principal.kind in {'human', 'service'}
             and grant.principal_id == principal.id and grant.channel_id == channel.id
             and action in grant.actions, 'principal has no channel grant')
    if principal.kind == 'service':
        _require(channel.id in principal.token_channel_ids
                 and action in principal.token_actions, 'service token scope mismatch')


def authorize_send(*, principal: Principal, current_zone_id: str,
                   channel: Channel, grant: ChannelGrant, source: Zone,
                   destination: Zone):
    _channel(channel, source, destination)
    _grant(principal, grant, channel, 'send')
    _require(principal.session_zone_id == current_zone_id == source.id,
             'source session mismatch')


def authorize_upload(*, principal: Principal, current_zone_id: str,
                     channel: Channel, grant: ChannelGrant, source: Zone,
                     destination: Zone, transfer: Transfer,
                     upload_owner_id: str, upload_source_zone_id: str,
                     upload_transfer_id: str, upload_state: str,
                     upload_expires_at: int, now: int):
    authorize_send(principal=principal, current_zone_id=current_zone_id,
                   channel=channel, grant=grant, source=source, destination=destination)
    _transfer_channel(transfer, channel)
    _require(transfer.owner_id == upload_owner_id == principal.id
             and upload_source_zone_id == source.id
             and upload_transfer_id == transfer.id
             and upload_state == transfer.state == 'uploading'
             and now < upload_expires_at and now < transfer.expires_at,
             'upload binding or state mismatch')


def _transfer_channel(transfer: Transfer, channel: Channel):
    _require(bool(transfer.id) and bool(transfer.owner_id) and bool(transfer.policy_id)
             and transfer.channel_id == channel.id
             and transfer.source_zone_id == channel.source_zone_id
             and transfer.destination_zone_id == channel.destination_zone_id,
             'transfer channel mismatch')


def authorize_download(*, principal: Principal, current_zone_id: str,
                       channel: Channel, grant: ChannelGrant, source: Zone,
                       destination: Zone, transfer: Transfer, now: int):
    _channel(channel, source, destination)
    _grant(principal, grant, channel, 'receive')
    _transfer_channel(transfer, channel)
    _require(principal.session_zone_id == current_zone_id == destination.id
             and transfer.owner_id == principal.id
             and transfer.state == 'released' and now < transfer.expires_at,
             'download binding or state mismatch')


def authorize_release(*, channel: Channel, source: Zone, destination: Zone,
                      transfer: Transfer, policy: PolicyVersion,
                      evidence: ScanEvidence, approval: Optional[Approval],
                      owner_enabled: bool, owner_grant: ChannelGrant, now: int):
    """Check business evidence; the caller separately fences the worker lease.

    Evidence must come from authenticated workers and approvals from the
    authorized approval service. This function never trusts browser evidence.
    """
    _channel(channel, source, destination)
    _transfer_channel(transfer, channel)
    _require(owner_enabled and owner_grant.principal_id == transfer.owner_id
             and owner_grant.channel_id == channel.id
             and {'send', 'receive'}.issubset(owner_grant.actions), 'owner authorization revoked')
    _require(transfer.state == 'pending_release' and now < transfer.expires_at
             and policy.id == transfer.policy_id and policy.channel_id == channel.id,
             'release state or policy mismatch')
    _require(len(transfer.sha256) == 64
             and all(c in '0123456789abcdef' for c in transfer.sha256)
             and evidence.transfer_id == transfer.id
             and evidence.sha256 == transfer.sha256 and evidence.policy_id == policy.id
             and evidence.integrity_verified and bool(policy.required_scanners)
             and policy.required_scanners.issubset(evidence.passed_scanners),
             'scan evidence incomplete or mismatched')
    if policy.approval_required:
        _require(approval is not None and approval.decision == 'approved'
                 and approval.transfer_id == transfer.id
                 and approval.sha256 == transfer.sha256
                 and approval.destination_zone_id == transfer.destination_zone_id
                 and approval.policy_id == policy.id
                 and bool(approval.approver_id) and approval.approver_id != transfer.owner_id,
                 'approval incomplete or mismatched')
