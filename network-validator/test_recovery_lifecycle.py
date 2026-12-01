"""Isolated capture recovery; synthetic interfaces and no packet transmission."""
import time
import unittest
from datetime import timedelta
from unittest.mock import Mock, patch

import test_passive_dns as fixtures
from test_passive_dns import STATE, PEER, frame
from validator import PassiveDnsEvidence, PASSIVE_TTL


class RecoveryLifecycleTests(unittest.TestCase):
    def test_partial_two_interface_open_failure_closes_every_socket(self):
        observer = PassiveDnsEvidence(['fixture0', 'fixture1'], state=lambda _: STATE)
        first, second = Mock(), Mock()
        second.bind.side_effect = OSError('Second synthetic interface disappeared')
        with patch('validator.socket.AF_PACKET', 17, create=True), patch(
                'validator.socket.socket', side_effect=[first, second]):
            self.assertFalse(observer._receive_generation())
        for raw in (first, second):
            raw.close.assert_called_once()
            raw.send.assert_not_called()
            raw.setsockopt.assert_not_called()
        self.assertFalse(observer.snapshot('a' * 32)['complete'])

    def test_reopen_quarantine_cannot_restore_old_evidence_or_extend_ttl(self):
        fixture = fixtures.PassiveTests()
        observer = fixture.fixture()
        observer.generation = 1
        observer.observe(frame(), PEER, 'fixture0', STATE, 1)
        self.assertEqual(len(observer.snapshot('a' * 32)['evidence']), 1)
        observer.invalidate('Synthetic interface disappeared')
        observer.generation = 2
        observer.ready = True  # A newly bound receive generation.
        fixture.now += .25
        fixture.wall += timedelta(seconds=.25)
        observer.observe(frame(), PEER, 'fixture0', STATE, 2)
        self.assertFalse(observer.snapshot('a' * 32)['complete'])
        fixture.now += PASSIVE_TTL
        fixture.wall += timedelta(seconds=PASSIVE_TTL)
        observer.observe(frame(), PEER, 'fixture0', STATE, 1)
        self.assertEqual(observer.snapshot('a' * 32)['evidence'], [])
        observer.observe(frame(tcp=True), PEER, 'fixture0', STATE, 2)
        current = observer.snapshot('a' * 32)
        self.assertTrue(current['complete'])
        self.assertEqual(current['interfaceGeneration'], 2)
        self.assertEqual(current['captureInstance'], observer.instance)
        fixture.now += PASSIVE_TTL
        fixture.wall += timedelta(seconds=PASSIVE_TTL)
        self.assertEqual(observer.snapshot('a' * 32)['evidence'], [])

    def test_real_backoff_wait_is_idle_cancellable_and_never_opens_raw_socket(self):
        attempts = []

        def absent(_):
            attempts.append(time.monotonic())
            raise OSError('Synthetic interface is absent')

        observer = PassiveDnsEvidence(['fixture0'], state=absent)
        with patch('validator.socket.socket') as create:
            observer.start()
            self.assertTrue(observer.stop.wait(.05) is False)
            deadline = time.monotonic() + 2.5
            while len(attempts) < 3 and time.monotonic() < deadline:
                time.sleep(.02)
            observer.stop.set()
            observer.thread.join(timeout=1)
            self.assertFalse(observer.thread.is_alive())
            create.assert_not_called()
        self.assertGreaterEqual(len(attempts), 3)
        self.assertGreaterEqual(attempts[1] - attempts[0], .20)
        self.assertGreaterEqual(attempts[2] - attempts[1], .45)
        self.assertLessEqual(len(attempts), 4)

    def test_successful_generation_resets_backoff_without_a_busy_retry_loop(self):
        observer = PassiveDnsEvidence(['fixture0'], state=lambda _: STATE)
        delays = []

        def wait(delay):
            delays.append(delay)
            return len(delays) == 5

        with patch.object(observer, '_receive_generation', side_effect=[False, False, True, False, False]), patch.object(
                observer.stop, 'wait', side_effect=wait):
            observer._receive()
        self.assertEqual(delays, [.25, .5, .25, .5, 1])


if __name__ == '__main__':
    unittest.main()
