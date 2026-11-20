import unittest
from dataclasses import replace

from sfss.zone_policy import (
    Approval, Channel, ChannelGrant, Gateway, PolicyVersion, Principal,
    ScanEvidence, Transfer, Zone, ZoneAccessDenied, authorize_download,
    authorize_release, authorize_send, authorize_upload, gateway_zone,
)


class ZonePolicyTests(unittest.TestCase):
    def setUp(self):
        self.office, self.lab, self.rd = Zone('office'), Zone('lab'), Zone('rd')
        self.channel = Channel('office-lab', 'office', 'lab')
        self.grant = ChannelGrant('alice', self.channel.id, frozenset({'send', 'receive'}))
        self.transfer = Transfer('t1', 'alice', self.channel.id, 'office', 'lab',
                                 'policy-v1', 'a' * 64, 'released', 200)
        self.download = dict(principal=Principal('alice', 'lab'), current_zone_id='lab',
                             channel=self.channel, grant=self.grant, source=self.office,
                             destination=self.lab, transfer=self.transfer, now=100)

    def test_certificate_identity_maps_only_to_its_enabled_zone(self):
        gateway = Gateway('gw-lab', 'lab', 'verified-lab-cert')
        args = dict(verified_certificate_identity='verified-lab-cert',
                    gateway=gateway, zone=self.lab)
        self.assertEqual(gateway_zone(**args), 'lab')
        for change in ({'verified_certificate_identity': 'browser-claimed-office'},
                       {'zone': self.office}, {'zone': replace(self.lab, enabled=False)},
                       {'gateway': replace(gateway, enabled=False)}):
            with self.subTest(change=change), self.assertRaises(ZoneAccessDenied):
                gateway_zone(**{**args, **change})

    def test_same_ad_user_cannot_download_from_other_zone_or_with_cross_zone_cookie(self):
        authorize_download(**self.download)
        for current, session in [('office', 'office'), ('rd', 'rd'),
                                 ('lab', 'office'), ('office', 'lab')]:
            with self.subTest(current=current, session=session), self.assertRaises(ZoneAccessDenied):
                authorize_download(**{**self.download, 'current_zone_id': current,
                    'principal': Principal('alice', session)})

    def test_download_rechecks_live_authorization_and_state(self):
        changes = [
            {'channel': replace(self.channel, enabled=False)},
            {'source': replace(self.office, enabled=False)},
            {'destination': replace(self.lab, enabled=False)},
            {'principal': Principal('alice', 'lab', enabled=False)},
            {'principal': Principal('bob', 'lab')},
            {'grant': replace(self.grant, actions=frozenset({'send'}))},
            {'grant': replace(self.grant, channel_id='office-rd')},
            {'now': 200},
            {'transfer': replace(self.transfer, destination_zone_id='rd')},
        ]
        changes += [{'transfer': replace(self.transfer, state=state)} for state in
                    ('uploading', 'pending_scan', 'scanning', 'pending_approval',
                     'pending_release', 'quarantined', 'rejected', 'expired')]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ZoneAccessDenied):
                authorize_download(**{**self.download, **change})

    def test_service_token_needs_both_channel_and_action_scopes(self):
        service = Principal('alice', 'lab', kind='service',
                            token_channel_ids=frozenset({self.channel.id}),
                            token_actions=frozenset({'receive'}))
        authorize_download(**{**self.download, 'principal': service})
        for principal in (replace(service, token_channel_ids=frozenset({'office-rd'})),
                          replace(service, token_actions=frozenset({'send'})),
                          replace(service, session_zone_id='office'),
                          replace(service, kind='admin')):
            with self.subTest(principal=principal), self.assertRaises(ZoneAccessDenied):
                authorize_download(**{**self.download, 'principal': principal})

    def test_upload_session_is_bound_to_user_transfer_and_source(self):
        args = dict(principal=Principal('alice', 'office'), current_zone_id='office',
                    channel=self.channel, grant=self.grant, source=self.office,
                    destination=self.lab, transfer=replace(self.transfer, state='uploading'),
                    upload_owner_id='alice', upload_source_zone_id='office',
                    upload_transfer_id='t1', upload_state='uploading',
                    upload_expires_at=150, now=100)
        authorize_upload(**args)
        for change in ({'upload_owner_id': 'bob'}, {'upload_transfer_id': 't2'},
                       {'upload_source_zone_id': 'rd'}, {'current_zone_id': 'rd'},
                       {'upload_state': 'completed'}, {'upload_expires_at': 100},
                       {'channel': replace(self.channel, enabled=False)},
                       {'transfer': replace(self.transfer, state='uploading', destination_zone_id='rd')}):
            with self.subTest(change=change), self.assertRaises(ZoneAccessDenied):
                authorize_upload(**{**args, **change})

    def test_unconfigured_direction_cannot_be_implicitly_reversed(self):
        args = dict(principal=Principal('alice', 'lab'), current_zone_id='lab',
                    channel=self.channel, grant=self.grant, source=self.lab, destination=self.office)
        with self.assertRaises(ZoneAccessDenied):
            authorize_send(**args)

    def release_args(self):
        return dict(channel=self.channel, source=self.office, destination=self.lab,
                    transfer=replace(self.transfer, state='pending_release'),
                    policy=PolicyVersion('policy-v1', self.channel.id, frozenset({'av', 'format'}), True),
                    evidence=ScanEvidence('t1', 'a' * 64, 'policy-v1', frozenset({'av', 'format'}), True),
                    approval=Approval('t1', 'a' * 64, 'lab', 'policy-v1', 'reviewer', 'approved'),
                    owner_enabled=True, owner_grant=self.grant, now=100)

    def test_approval_cannot_be_reused_for_another_file_target_or_policy(self):
        args = self.release_args()
        authorize_release(**args)
        for fields in ({'transfer_id': 't2'}, {'sha256': 'b' * 64},
                       {'destination_zone_id': 'rd'}, {'policy_id': 'policy-v2'},
                       {'approver_id': 'alice'}, {'decision': 'rejected'}):
            with self.subTest(fields=fields), self.assertRaises(ZoneAccessDenied):
                authorize_release(**{**args, 'approval': replace(args['approval'], **fields)})
        with self.assertRaises(ZoneAccessDenied):
            authorize_release(**{**args, 'approval': None})

    def test_release_fails_closed_on_incomplete_scan_and_revocation(self):
        args = self.release_args()
        changes = [
            {'owner_enabled': False}, {'channel': replace(self.channel, enabled=False)},
            {'owner_grant': replace(self.grant, actions=frozenset({'send'}))},
            {'now': 200}, {'transfer': self.transfer},
            {'policy': replace(args['policy'], id='policy-v2')},
            {'policy': replace(args['policy'], required_scanners=frozenset())},
        ]
        changes += [{'evidence': replace(args['evidence'], **fields)} for fields in
                    ({'transfer_id': 't2'}, {'sha256': 'b' * 64}, {'policy_id': 'policy-v2'},
                     {'passed_scanners': frozenset({'av'})}, {'integrity_verified': False})]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ZoneAccessDenied):
                authorize_release(**{**args, **change})

    def test_policy_without_approval_still_requires_complete_scan(self):
        args = self.release_args()
        args.update(policy=replace(args['policy'], approval_required=False), approval=None)
        authorize_release(**args)
        with self.assertRaises(ZoneAccessDenied):
            authorize_release(**{**args, 'evidence': replace(args['evidence'], integrity_verified=False)})


if __name__ == '__main__':
    unittest.main()
