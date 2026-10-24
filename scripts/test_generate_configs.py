#!/usr/bin/env python3
"""Filesystem and command-line checks for deployment generation."""

import contextlib
import importlib.util
import io
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import re
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True

SCRIPT = Path(__file__).with_name('generate_configs.py')
SPEC = importlib.util.spec_from_file_location('generate_configs', SCRIPT)
generator = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = generator
SPEC.loader.exec_module(generator)


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.output = self.root / 'deployment'
        self.certgen = self.root / 'certgen'
        self.certgen.write_text('#!/bin/sh\nprintf CERT > stunnel_cert.pem\nprintf KEY > private_key.pem\n')
        self.certgen.chmod(0o700)
        self.arguments = ['--server', '192.0.2.1:443', '--certgen', str(self.certgen),
                          '--output', str(self.output)]

    def options(self, extra=(), real=False):
        arguments = self.arguments + list(extra)
        if real:
            root = SCRIPT.resolve().parents[1]
            candidates = [Path(os.environ['STUNNEL_CERTGEN'])] if 'STUNNEL_CERTGEN' in os.environ else [root / 'target/release/certgen', root / 'target/debug/certgen']
            binary = next((p for p in candidates if p.is_file()), None)
            if binary is None:
                self.skipTest('build certgen or set STUNNEL_CERTGEN for generation checks')
            arguments += ['--certgen', str(binary)]
        return generator.parse_options(arguments)

    def assert_clean_failure(self):
        self.assertFalse(os.path.lexists(self.output))
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['certgen'])

    def test_cli_help(self):
        result = subprocess.run([sys.executable, str(SCRIPT), '--help'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn('--server', result.stdout)
        for address in ('203.0.113.10:4443', '203.0.113.11:4443',
                        '198.51.100.20:4443', '198.51.100.21:4443'):
            self.assertIn(address, result.stdout)

    def test_cli_defaults_generate_deployment_and_refuse_repeat(self):
        binary = self.options(real=True).certgen
        command = [sys.executable, str(SCRIPT.resolve()), '--certgen', str(binary)]
        result = subprocess.run(command, cwd=self.root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {'server-1', 'server-2', 'relay-1', 'relay-2', 'client', 'README.md'})
        client = (self.output / 'client/config.toml').read_text()
        self.assertIn('socks5_listen = "127.0.0.1:1080"', client)
        self.assertIn('http_listen = "127.0.0.1:1090"', client)
        self.assertIn('[routing]\nbypass_local = true', client)
        self.assertIn('# [[routing.rules]]', client)
        original = {p.relative_to(self.output): p.read_bytes()
                    for p in self.output.rglob('*') if p.is_file()}
        repeated = subprocess.run(command, cwd=self.root, capture_output=True, text=True)
        self.assertNotEqual(repeated.returncode, 0)
        self.assertIn('output already exists', repeated.stderr)
        self.assertEqual(original, {p.relative_to(self.output): p.read_bytes()
                                   for p in self.output.rglob('*') if p.is_file()})

    def test_defaults_generate_relay_and_server_placeholders(self):
        options = generator.parse_options(self.arguments[2:])
        generator.generate(options)
        self.assertEqual(str(options.servers[0]), '203.0.113.10:4443')
        self.assertEqual([str(item) for item in options.relays], ['198.51.100.20:4443', '198.51.100.21:4443'])
        self.assertIn('198.51.100.20:4443', (self.output / 'client/config.toml').read_text())
        self.assertIn('203.0.113.10:4443', (self.output / 'relay-1/config.toml').read_text())
        instructions = (self.output / 'README.md').read_text()
        self.assertIn('servers[].server_addr', instructions)
        self.assertIn('upstreams[].server_addr', instructions)

    def test_explicit_addresses_replace_defaults_and_preserve_server_order(self):
        options = self.options(['--server', '[2001:db8::1]:8443', '--relay', '198.51.100.1:443'])
        self.assertEqual([str(item) for item in options.servers], ['192.0.2.1:443', '[2001:db8::1]:8443'])
        self.assertEqual([str(item) for item in options.relays], ['198.51.100.1:443'])

    def test_no_relay_generates_direct_client(self):
        options = generator.parse_options(self.arguments[2:] + ['--no-relay'])
        generator.generate(options)
        self.assertEqual(options.relays, ())
        self.assertFalse(any(self.output.glob('relay*')))
        client = (self.output / 'client/config.toml').read_text()
        self.assertIn('203.0.113.10:4443', client)
        self.assertNotIn('198.51.100.20', client)

    def test_explicit_relay_keeps_default_server(self):
        options = generator.parse_options(self.arguments[2:] + ['--relay', '198.51.100.1:443'])
        self.assertEqual([str(item) for item in options.servers], ['203.0.113.10:4443', '203.0.113.11:4443'])
        self.assertEqual([str(item) for item in options.relays], ['198.51.100.1:443'])

    def test_relay_and_no_relay_conflict(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.options(['--relay', '198.51.100.1:443', '--no-relay'])
        self.assert_clean_failure()

    def test_quic_table_matches_transport(self):
        for transport in ('anytls', 'tlstcp', 'quic', 's2n-quic'):
            with self.subTest(transport=transport):
                generator.generate(self.options(['--transport', transport, '--server', '192.0.2.2:443'], real=True))
                for role in ('server-1', 'server-2', 'relay-1', 'relay-2'):
                    config = (self.output / role / 'config.toml').read_text()
                    if transport in ('quic', 's2n-quic'):
                        self.assertIn(f'[quic]\nserver_type = "{transport}"', config)
                    else:
                        self.assertNotIn('[quic]', config)
                for path in self.output.glob('*/config.toml'):
                    config = path.read_text()
                    if transport != 'anytls':
                        self.assertNotIn('password', config)
                        self.assertNotIn('[anytls]', config)
                        self.assertNotIn('.anytls]', config)
                for role in ('relay-1', 'relay-2'):
                    for suffix in ('cert', 'key'):
                        self.assertEqual((self.output / role / f'relay-{suffix}.pem').read_bytes(),
                                         (self.output / 'client' / f'relay-{suffix}.pem').read_bytes())
                        self.assertEqual((self.output / role / f'server-{suffix}.pem').read_bytes(),
                                         (self.output / 'server-1' / f'server-{suffix}.pem').read_bytes())
                        self.assertNotEqual((self.output / role / f'relay-{suffix}.pem').read_bytes(),
                                            (self.output / role / f'server-{suffix}.pem').read_bytes())
                for suffix in ('cert', 'key'):
                    self.assertEqual((self.output / 'server-1' / f'server-{suffix}.pem').read_bytes(),
                                     (self.output / 'server-2' / f'server-{suffix}.pem').read_bytes())
                shutil.rmtree(self.output)

    def test_relay_bundles_are_private_and_contain_only_needed_credentials(self):
        generator.generate(self.options(['--server', '[2001:db8::1]:8443', '--relay', '198.51.100.1:443'], real=True))
        expected = {'client': {'relay'}, 'relay-1': {'relay', 'server'},
                    'server-1': {'server'}, 'server-2': {'server'}}
        for role, listeners in expected.items():
            files = {p.name for p in (self.output / role).iterdir()}
            self.assertEqual(files, {'config.toml'} | {f'{name}-{suffix}.pem'
                             for name in listeners for suffix in ('cert', 'key')})
        for path in [self.output, *self.output.rglob('*')]:
            self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)
        client = (self.output / 'client/config.toml').read_text()
        relay = (self.output / 'relay-1/config.toml').read_text()
        self.assertIn('127.0.0.1:1080', client)
        self.assertNotIn('192.0.2.1', client)
        self.assertLess(relay.index('192.0.2.1:443'), relay.index('[2001:db8::1]:8443'))
        self.assertIn('listen = "[::]:8443"', (self.output / 'server-2/config.toml').read_text())
        password = client.split('password = "')[1].split('"')[0]
        self.assertIn(password, relay)
        self.assertNotIn(password, (self.output / 'server-1/config.toml').read_text())
        self.assertNotIn(password, (self.output / 'README.md').read_text())

    def test_default_topology_credentials_and_passwords(self):
        binary = self.options(real=True).certgen
        options = generator.parse_options(self.arguments[2:] + ['--certgen', str(binary)])
        generator.generate(options)
        configs = {role: (self.output / role / 'config.toml').read_text()
                   for role in ('client', 'relay-1', 'relay-2', 'server-1', 'server-2')}
        self.assertEqual(re.findall(r'server_addr = "(.*?)"', configs['client']),
                         ['198.51.100.20:4443', '198.51.100.21:4443'])
        passwords = {role: re.findall(r'password = "(.*?)"', config)[0]
                     for role, config in configs.items() if role != 'client'}
        self.assertEqual(passwords['relay-1'], passwords['relay-2'])
        self.assertEqual(passwords['server-1'], passwords['server-2'])
        self.assertNotEqual(passwords['relay-1'], passwords['server-1'])
        for suffix in ('cert', 'key'):
            material = {role: (self.output / role / f'{role.split("-")[0]}-{suffix}.pem').read_bytes()
                        for role in passwords}
            self.assertEqual(material['relay-1'], material['relay-2'])
            self.assertEqual(material['server-1'], material['server-2'])
            self.assertNotEqual(material['relay-1'], material['server-1'])
        for role, config in configs.items():
            names = ['relay-1', 'relay-2'] if role == 'client' else [role]
            peer_names = names if role == 'client' else []
            if role.startswith('relay'):
                peer_names = ['server-1', 'server-2']
                names += peer_names
                self.assertEqual(re.findall(r'server_addr = "(.*?)"', config),
                                 ['203.0.113.10:4443', '203.0.113.11:4443'])
            elif role.startswith('server'):
                self.assertNotIn('server_addr', config)
            self.assertEqual({path.name for path in (self.output / role).iterdir()},
                             {'config.toml'} | {f'{name}-{suffix}.pem'
                              for name in {name.split('-')[0] for name in names} for suffix in ('cert', 'key')})
            expected_passwords = ([] if role == 'client' else [passwords[role]])
            expected_passwords += [passwords[name] for name in peer_names]
            self.assertEqual(re.findall(r'password = "(.*?)"', config), expected_passwords)
            self.assertEqual(re.findall(r'tunnel_type = "(.*?)"', config),
                             ['anytls'] * len(peer_names))
            for filename in re.findall(r'(?:server_cert|private_key|priv_key|cert) = "(.*?)"', config):
                self.assertTrue((self.output / role / filename).is_file(), filename)
                self.assertTrue((self.output / role / filename).read_bytes(), filename)
            for target in peer_names:
                for suffix in ('cert', 'key'):
                    self.assertEqual((self.output / role / f'{target.split("-")[0]}-{suffix}.pem').read_bytes(),
                                     (self.output / target / f'{target.split("-")[0]}-{suffix}.pem').read_bytes())
        instructions = (self.output / 'README.md').read_text()
        for role in configs:
            self.assertIn(f'cd {role}\n', instructions)
        for password in passwords.values():
            self.assertNotIn(password, instructions)
        for text in ('Relays are alternatives', 'Transport: `anytls`',
                     'HTTP proxy: `127.0.0.1:1090`', 'SOCKS5 proxy: `127.0.0.1:1080`',
                     'repeat --relay or --server', 'same-host setup'):
            self.assertIn(text, instructions)
        original = {(group, suffix): (self.output / f'{group}-1' / f'{group}-{suffix}.pem').read_bytes()
                    for group in ('server', 'relay') for suffix in ('cert', 'key')}
        shutil.rmtree(self.output)
        generator.generate(options)
        for (group, suffix), material in original.items():
            self.assertNotEqual(material, (self.output / f'{group}-1' / f'{group}-{suffix}.pem').read_bytes())
        for group in ('server', 'relay'):
            config = (self.output / f'{group}-1/config.toml').read_text()
            self.assertNotEqual(passwords[f'{group}-1'], re.findall(r'password = "(.*?)"', config)[0])

    def test_repeated_relays_replace_defaults_and_keep_order(self):
        options = self.options(['--relay', '198.51.100.9:8443',
                                '--relay', '[2001:db8::9]:9443',
                                '--relay', '198.51.100.8:4443'])
        generator.generate(options)
        client = (self.output / 'client/config.toml').read_text()
        self.assertEqual(re.findall(r'server_addr = "(.*?)"', client),
                         ['198.51.100.9:8443', '[2001:db8::9]:9443', '198.51.100.8:4443'])
        for role in ('relay-1', 'relay-2', 'relay-3'):
            config = (self.output / role / 'config.toml').read_text()
            self.assertEqual(re.findall(r'server_addr = "(.*?)"', config), ['192.0.2.1:443'])
        instructions = (self.output / 'README.md').read_text()
        self.assertIn('relay-3', instructions)
        self.assertIn('[2001:db8::9]:9443', instructions)
        self.assertNotIn('203.0.113.11', instructions)
        self.assertNotIn('server-2', instructions)

    def test_direct_default_servers_have_matching_credentials(self):
        binary = self.options(real=True).certgen
        generator.generate(generator.parse_options(self.arguments[2:] + ['--no-relay', '--certgen', str(binary)]))
        client = (self.output / 'client/config.toml').read_text()
        self.assertEqual(re.findall(r'server_addr = "(.*?)"', client),
                         ['203.0.113.10:4443', '203.0.113.11:4443'])
        self.assertEqual({path.name for path in self.output.iterdir()},
                         {'client', 'server-1', 'server-2', 'README.md'})
        self.assertEqual({path.name for path in (self.output / 'client').iterdir()},
                         {'config.toml', 'server-cert.pem', 'server-key.pem'})
        passwords = re.findall(r'password = "(.*?)"', client)
        self.assertEqual(len(passwords), 2)
        self.assertEqual(passwords[0], passwords[1])
        for i, password in enumerate(passwords, 1):
            server = (self.output / f'server-{i}/config.toml').read_text()
            self.assertEqual([password], re.findall(r'password = "(.*?)"', server))
            self.assertEqual({path.name for path in (self.output / f'server-{i}').iterdir()},
                             {'config.toml', 'server-cert.pem', 'server-key.pem'})
            for suffix in ('cert', 'key'):
                self.assertEqual((self.output / 'client' / f'server-{suffix}.pem').read_bytes(),
                                 (self.output / f'server-{i}' / f'server-{suffix}.pem').read_bytes())
        instructions = (self.output / 'README.md').read_text()
        self.assertIn('directly', instructions)
        self.assertNotIn('relay-1', instructions)
        self.assertNotIn('198.51.100.20', instructions)

    def test_later_endpoints_reject_duplicates_and_self_loops(self):
        invalid = [
            ['--relay', '198.51.100.1:443', '--relay', '[::ffff:198.51.100.1]:443'],
            ['--relay', '198.51.100.1:443', '--relay', '192.0.2.1:443'],
            ['--relay', '198.51.100.1:443', '--relay', '[::ffff:192.0.2.1]:443'],
            ['--relay', '198.51.100.1:8443', '--relay', '198.51.100.2:443',
             '--server', '127.0.0.2:443'],
            ['--relay', '198.51.100.1:8443', '--relay', '[2001:db8::1]:443',
             '--server', '[::1]:443'],
            ['--relay', '[2001:db8::1]:443', '--server', '[::ffff:127.0.0.1]:443'],
            ['--relay', '198.51.100.1:443', '--relay', '[::ffff:0.0.0.0]:8443'],
            ['--relay', '198.51.100.1:443', '--relay', '224.0.0.1:8443'],
            ['--server', '192.0.2.2:443', '--server', '[::ffff:192.0.2.2]:443'],
        ]
        for extra in invalid:
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.options(extra)
                self.assert_clean_failure()

    def test_ipv4_relay_does_not_capture_ipv6_loopback_upstream(self):
        options = self.options(['--relay', '198.51.100.1:443', '--server', '[::1]:443'])
        generator.generate(options)
        relay = (self.output / 'relay-1/config.toml').read_text()
        self.assertIn('listen = "0.0.0.0:443"', relay)
        self.assertEqual(re.findall(r'server_addr = "(.*?)"', relay), ['192.0.2.1:443', '[::1]:443'])

    def test_second_group_failure_cleans_earlier_credentials(self):
        self.certgen.write_text('#!/bin/sh\ncase "$PWD" in */relay) exit 1;; esac\n'
                                'printf CERT > stunnel_cert.pem\nprintf KEY > private_key.pem\n')
        options = generator.parse_options(self.arguments[2:])
        with self.assertRaisesRegex(ValueError, 'certgen failed for relay'):
            generator.generate(options)
        self.assert_clean_failure()

    def test_certgen_runs_once_per_present_group(self):
        for direct, count in ((False, 1), (False, 3), (True, 1), (True, 3)):
            with self.subTest(direct=direct, count=count):
                addresses = [argument for i in range(count)
                             for argument in ('--server', f'192.0.2.{i + 1}:443')]
                addresses += ['--no-relay'] if direct else [argument for i in range(count)
                              for argument in ('--relay', f'198.51.100.{i + 1}:443')]
                options = generator.parse_options(self.arguments[2:] + addresses)
                with patch.object(generator.subprocess, 'run', wraps=subprocess.run) as run:
                    generator.generate(options)
                self.assertEqual(run.call_count, 1 if direct else 2)
                self.assertEqual([call.kwargs['cwd'].name for call in run.call_args_list],
                                 ['server'] if direct else ['server', 'relay'])
                shutil.rmtree(self.output)

    def test_group_creation_shares_credentials_and_redacts_nested_repr(self):
        options = generator.parse_options(self.arguments[2:])
        with patch.object(generator.subprocess, 'run', wraps=subprocess.run) as run:
            self.assertEqual(generator.create_listeners('relay', (), options, self.root), ())
            run.assert_not_called()
            self.assertFalse((self.root / 'relay').exists())
            listeners = generator.create_listeners('server', options.servers, options, self.root)
        self.assertEqual(run.call_count, 1)
        self.assertEqual([listener.name for listener in listeners], ['server-1', 'server-2'])
        self.assertEqual([listener.endpoint for listener in listeners], list(options.servers))
        self.assertIs(listeners[0].credentials, listeners[1].credentials)
        credentials = listeners[0].credentials
        self.assertTrue(credentials.password)
        self.assertNotIn(credentials.password, repr(credentials))
        self.assertNotIn(credentials.password, repr(listeners))

    def test_separate_ipv4_wildcard_and_ipv6_loopback_proxies(self):
        options = self.options(['--socks5-listen', '0.0.0.0:1080',
                                '--http-listen', '[::1]:1080'], real=True)
        result = subprocess.run([sys.executable, str(SCRIPT), *self.arguments,
                                 '--certgen', str(options.certgen),
                                 '--socks5-listen', '0.0.0.0:1080', '--http-listen', '[::1]:1080'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        config = (self.output / 'client/config.toml').read_text()
        self.assertIn('socks5_listen = "0.0.0.0:1080"', config)
        self.assertIn('http_listen = "[::1]:1080"', config)

    def test_invalid_arguments_do_not_write(self):
        invalid = [ ['--server', 'example.com:443'], ['--server', '0.0.0.0:443'],
                    ['--server', '[::]:443'], ['--server', '192.0.2.1:443'],
                    ['--server', '[::ffff:192.0.2.1]:443'],
                    ['--server', '192.0.2.2:0'], ['--server', '[fe80::1%eth0]:443'],
                    ['--http-listen', '127.0.0.1:1080'],
                    ['--socks5-listen', '[::ffff:0.0.0.0]:1080', '--http-listen', '127.0.0.1:1080'],
                    ['--relay', '198.51.100.1:443', '--server', '127.0.0.1:443'] ]
        for extra in invalid:
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.options(extra)
                self.assert_clean_failure()

    def test_existing_outputs_are_preserved(self):
        for kind in ('empty', 'nonempty', 'file', 'dangling', 'symlink'):
            with self.subTest(kind=kind):
                if kind in ('empty', 'nonempty'):
                    self.output.mkdir()
                    if kind == 'nonempty':
                        (self.output / 'keep').write_text('original')
                elif kind == 'file':
                    self.output.write_text('original')
                else:
                    self.output.symlink_to(self.root / ('missing' if kind == 'dangling' else 'certgen'))
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    self.options()
                self.assertTrue(os.path.lexists(self.output))
                if kind == 'nonempty':
                    self.assertEqual((self.output / 'keep').read_text(), 'original')
                if kind == 'file':
                    self.assertEqual(self.output.read_text(), 'original')
                if self.output.is_symlink() or self.output.is_file():
                    self.output.unlink()
                else:
                    shutil.rmtree(self.output)

    def test_certgen_failure_and_bad_outputs_clean_staging(self):
        for body in ('exit 1', 'printf CERT > stunnel_cert.pem',
                     'ln -s /etc/passwd stunnel_cert.pem; printf KEY > private_key.pem',
                     'touch stunnel_cert.pem private_key.pem'):
            with self.subTest(body=body):
                self.certgen.write_text('#!/bin/sh\n' + body + '\n')
                with self.assertRaises((ValueError, OSError)):
                    generator.generate(self.options())
                self.assert_clean_failure()

    def test_timeout_cleans_staging(self):
        options = self.options()
        with patch.object(generator.subprocess, 'run', side_effect=subprocess.TimeoutExpired('certgen', 30)):
            with self.assertRaisesRegex(ValueError, 'timed out'):
                generator.generate(options)
        self.assert_clean_failure()

    def test_publish_failure_cleans_owned_output(self):
        options = self.options(real=True)
        original = Path.rename
        calls = 0

        def fail_second(source, target):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError('injected move failure')
            return original(source, target)

        with patch.object(Path, 'rename', fail_second), self.assertRaises(OSError):
            generator.generate(options)
        self.assert_clean_failure()

    def test_racing_output_is_not_removed(self):
        options = self.options(real=True)
        original = Path.mkdir

        def race(path, *args, **kwargs):
            if path == self.output:
                original(path)
                (path / 'keep').write_text('racer')
            return original(path, *args, **kwargs)

        with patch.object(Path, 'mkdir', race), self.assertRaises(FileExistsError):
            generator.generate(options)
        self.assertEqual((self.output / 'keep').read_text(), 'racer')
        self.assertFalse(any(p.name.startswith('.stunnel-') for p in self.root.iterdir()))

    def test_real_certgen_if_built(self):
        options = self.options(['--no-relay'], real=True)
        generator.generate(options)
        certificate = (self.output / 'client/server-cert.pem').read_text()
        self.assertIn('BEGIN CERTIFICATE', certificate)
        self.assertEqual(certificate, (self.output / 'server-1/server-cert.pem').read_text())
        self.assertIn('PRIVATE KEY', (self.output / 'client/server-key.pem').read_text())


if __name__ == '__main__':
    unittest.main()
