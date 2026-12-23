<?php
declare(strict_types=1);

namespace Spire\Tests;

use PHPUnit\Framework\TestCase;
use Spire\{Config, Request};

/** Client address and TLS come from REMOTE_ADDR and Apache unless a trusted proxy is configured. */
final class RequestTest extends TestCase
{
    public function testForwardedHeadersAreIgnoredWithoutATrustedProxy(): void
    {
        $this->assertSame('203.0.113.10', Request::clientIp('203.0.113.10', '1.2.3.4', []));
        $this->assertFalse(Request::isHttps(false, 'https', '203.0.113.10', []));
    }

    public function testTrustedProxyUsesTheRightmostUntrustedForwardedAddress(): void
    {
        $trusted = ['10.0.0.1', '10.0.0.2'];
        // A client can prepend anything; the proxy appends the address it saw.
        $this->assertSame(
            '203.0.113.9',
            Request::clientIp('10.0.0.1', '198.51.100.1, 6.6.6.6, 203.0.113.9, 10.0.0.2', $trusted),
        );
        $this->assertSame('203.0.113.9', Request::clientIp('10.0.0.1', '203.0.113.9', $trusted));
        $this->assertSame('10.0.0.1', Request::clientIp('10.0.0.1', 'not-an-ip', $trusted), 'garbage falls back to the peer');
        $this->assertSame('10.0.0.1', Request::clientIp('10.0.0.1', null, $trusted));
    }

    public function testTrustedProxyHttpsFlag(): void
    {
        $this->assertTrue(Request::isHttps(true, null, '203.0.113.10', []));
        $this->assertTrue(Request::isHttps(false, 'https', '10.0.0.1', ['10.0.0.1']));
        $this->assertTrue(Request::isHttps(false, 'HTTPS, http', '10.0.0.1', ['10.0.0.1']));
        $this->assertFalse(Request::isHttps(false, 'http', '10.0.0.1', ['10.0.0.1']));
        $this->assertFalse(Request::isHttps(false, 'https', '203.0.113.10', ['10.0.0.1']));
    }

    public function testTrustedProxiesConfigAcceptsAListOrCommaStringAndDropsJunk(): void
    {
        $this->assertSame(
            ['10.0.0.1'],
            (new Config(['security' => ['trusted_proxies' => ['10.0.0.1', 'nope', 7]]]))->trustedProxies(),
        );
        $this->assertSame(
            ['10.0.0.1', '::1'],
            (new Config(['security' => ['trusted_proxies' => '10.0.0.1, ::1, bogus']]))->trustedProxies(),
        );
        $this->assertSame([], (new Config([]))->trustedProxies());
        $this->assertSame([], (new Config(['security' => ['trusted_proxies' => true]]))->trustedProxies());
    }
}
