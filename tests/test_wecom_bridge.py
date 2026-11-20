import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock


spec = importlib.util.spec_from_file_location('wecom_bridge', Path(__file__).parents[1] / 'scripts/wecom_bridge.py')
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class WeComBridgeTests(unittest.TestCase):
    def message(self, **updates):
        body = {'aibotid': 'bot', 'chattype': 'single', 'from': {'userid': 'owner'},
                'msgtype': 'text', 'text': {'content': '指令 继续实现'}, 'msgid': 'm1'}
        body.update(updates)
        return {'cmd': 'aibot_msg_callback', 'body': body}

    def test_only_bound_human_single_chat_text_is_accepted(self):
        self.assertEqual(bridge.accepted_message(self.message(), 'bot', 'owner'), ('m1', '指令 继续实现'))
        for change in ({'from': {'userid': 'other'}}, {'chattype': 'group'},
                       {'aibotid': 'other'}, {'msgtype': 'image'}, {'msgid': ''},
                       {'compat_info': {'source': 'ai_assistant'}},
                       {'text': {'content': 'a' * 4001}}):
            with self.subTest(change=change):
                self.assertIsNone(bridge.accepted_message(self.message(**change), 'bot', 'owner'))

    def test_duplicate_callback_does_not_repeat_external_effect(self):
        with tempfile.TemporaryDirectory() as directory:
            with bridge.database(str(Path(directory) / 'bridge.db')) as db:
                api = Mock()
                api.command.return_value = 'accepted'
                bridge.handle_message(self.message(), 'bot', 'owner', db, api)
                bridge.handle_message(self.message(), 'bot', 'owner', db, api)
                api.command.assert_called_once()
                self.assertEqual(db.execute('SELECT COUNT(*) FROM notices').fetchone()[0], 1)

    def test_uncertain_submission_is_not_replayed_or_claimed_successful(self):
        with tempfile.TemporaryDirectory() as directory:
            with bridge.database(str(Path(directory) / 'bridge.db')) as db:
                api = Mock()
                api.command.side_effect = TimeoutError('may already have reached the server')
                bridge.handle_message(self.message(), 'bot', 'owner', db, api)
                bridge.handle_message(self.message(), 'bot', 'owner', db, api)
                api.command.assert_called_once()
                self.assertEqual(db.execute('SELECT state FROM received').fetchone()[0], 'unknown')
                self.assertIn('未能确认', db.execute('SELECT text FROM notices').fetchone()[0])

    def test_prompt_uses_fixed_session_and_deterministic_id(self):
        api = bridge.OpenCode('ses_example')
        api.request = Mock(side_effect=lambda method, path, body: {'data': {'id': body['id']}})
        self.assertIn('已提交', api.command('指令 检查上传授权', 'm1'))
        args = api.request.call_args.args
        self.assertEqual(args[:2], ('post', '/prompt'))
        self.assertEqual(args[2]['delivery'], 'steer')
        self.assertTrue(args[2]['resume'])
        self.assertIn('检查上传授权', args[2]['text'])
        first = args[2]['id']
        api.command('指令 检查上传授权', 'm1')
        self.assertEqual(api.request.call_args.args[2]['id'], first)

    def test_unknown_command_is_help_not_shell_execution(self):
        api = bridge.OpenCode('ses_example')
        api.request = Mock()
        self.assertEqual(api.command('rm -rf anything', 'm1'), bridge.HELP)
        api.request.assert_not_called()

    def test_no_success_ack_without_admission_receipt(self):
        api = bridge.OpenCode('ses_example')
        api.request = Mock(return_value={'data': {}})
        with self.assertRaises(RuntimeError):
            api.command('继续', 'm1')

    def test_pause_is_explicit_interrupt_not_queued_prompt(self):
        api = bridge.OpenCode('ses_example')
        api.request = Mock(return_value={'interrupted': True})
        self.assertIn('主会话已中断', api.command('暂停', 'm1'))
        api.request.assert_called_once_with('post', '/interrupt?resume=false')

    def test_status_uses_live_active_sessions(self):
        api = bridge.OpenCode('ses_example')
        api.request = Mock(return_value={'data': {'ses_example': {'type': 'running'}}})
        self.assertIn('执行中', api.command('状态', 'm1'))
        api.request.return_value = {'data': {}}
        self.assertIn('空闲', api.command('状态', 'm2'))

    def test_secret_permissions_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            secret = Path(directory) / 'secret'
            secret.write_text('test-secret')
            secret.chmod(0o600)
            self.assertEqual(bridge.credential(secret, 'bot'), 'test-secret')
            link = Path(directory) / 'link'
            link.symlink_to(secret)
            with self.assertRaises(OSError):
                bridge.private_text(link)
            secret.chmod(0o644)
            with self.assertRaises(ValueError):
                bridge.private_text(secret)


if __name__ == '__main__':
    unittest.main()
