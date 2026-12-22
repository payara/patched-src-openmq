/*
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0, which is available at
 * http://www.eclipse.org/legal/epl-2.0.
 *
 * This Source Code may also be made available under the following Secondary
 * Licenses when the conditions for such availability set forth in the
 * Eclipse Public License v. 2.0 are satisfied: GNU General Public License,
 * version 2 with the GNU Classpath Exception, which is available at
 * https://www.gnu.org/software/classpath/license.html.
 *
 * SPDX-License-Identifier: EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0
 */

package com.sun.messaging.jmq.jmsserver.data.handlers.admin;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@link DebugAccessPolicy}, the gate that decides whether the DEBUG admin message
 * (CVE-2026-96670) may be processed.
 *
 * <p>These tests exercise the {@code (String modePropertyValue, byte[] remoteIP)} overloads
 * directly, rather than the {@code Globals}-reading convenience overload, so they don't
 * require a running broker ({@code BrokerConfig} can only be constructed against one).
 */
class DebugAccessPolicy_Test {

    /** Loopback. */
    private static final byte[] LOOPBACK_IP = { 127, 0, 0, 1 };

    /** A documentation-range address (RFC 5737) guaranteed not to be a local interface. */
    private static final byte[] REMOTE_IP = { (byte) 203, 0, 113, 7 };

    @AfterEach
    void resetStartupMode() {
        DebugAccessPolicy.initialize((String) null);
    }

    // --- startup capture (what AdminDataHandler actually enforces) -------

    @Test
    void startupModeDefaultsToDisabledAndRejectsEveryPeer() {
        DebugAccessPolicy.initialize((String) null);

        assertThat(DebugAccessPolicy.getStartupMode()).isEqualTo(DebugAccessPolicy.Mode.DISABLED);
        assertThat(DebugAccessPolicy.isDebugAllowed(LOOPBACK_IP)).isFalse();
        assertThat(DebugAccessPolicy.isDebugAllowed(REMOTE_IP)).isFalse();
    }

    @Test
    void startupModeLocalAllowsOnlyLocalPeers() {
        DebugAccessPolicy.initialize("local");

        assertThat(DebugAccessPolicy.isDebugAllowed(LOOPBACK_IP)).isTrue();
        assertThat(DebugAccessPolicy.isDebugAllowed(REMOTE_IP)).isFalse();
        assertThat(DebugAccessPolicy.isDebugAllowed((byte[]) null)).isFalse();
    }

    @Test
    void startupModeEnabledAllowsEveryPeer() {
        DebugAccessPolicy.initialize("enabled");

        assertThat(DebugAccessPolicy.isDebugAllowed(LOOPBACK_IP)).isTrue();
        assertThat(DebugAccessPolicy.isDebugAllowed(REMOTE_IP)).isTrue();
    }

    @Test
    void startupModeIsUnaffectedByLaterStringOverloadCalls() {
        DebugAccessPolicy.initialize("disabled");

        // Evaluating some other value through the stateless overload must not change what the
        // broker enforces; only initialize() (broker startup) can.
        assertThat(DebugAccessPolicy.isDebugAllowed("enabled", REMOTE_IP)).isTrue();
        assertThat(DebugAccessPolicy.isDebugAllowed(REMOTE_IP)).isFalse();
        assertThat(DebugAccessPolicy.getStartupMode()).isEqualTo(DebugAccessPolicy.Mode.DISABLED);
    }

    @Test
    void startupModeWithUnrecognizedValueFailsClosed() {
        DebugAccessPolicy.initialize("yes-please");

        assertThat(DebugAccessPolicy.getStartupMode()).isEqualTo(DebugAccessPolicy.Mode.DISABLED);
        assertThat(DebugAccessPolicy.isDebugAllowed(LOOPBACK_IP)).isFalse();
    }

    @Test
    void propertyNameIsTheDocumentedOne() {
        assertThat(DebugAccessPolicy.PROP_MODE).isEqualTo("imq.admin.debug.mode");
    }

    // --- getMode -------------------------------------------------------

    @Test
    void shouldDefaultToDisabledWhenPropertyIsUnset() {
        assertThat(DebugAccessPolicy.getMode(null)).isEqualTo(DebugAccessPolicy.Mode.DISABLED);
    }

    @Test
    void shouldDefaultToDisabledOnUnrecognizedValue() {
        assertThat(DebugAccessPolicy.getMode("sure-why-not")).isEqualTo(DebugAccessPolicy.Mode.DISABLED);
    }

    @Test
    void shouldParseModesCaseInsensitivelyAndTrimmed() {
        assertThat(DebugAccessPolicy.getMode(" Local ")).isEqualTo(DebugAccessPolicy.Mode.LOCAL);
        assertThat(DebugAccessPolicy.getMode("ENABLED")).isEqualTo(DebugAccessPolicy.Mode.ENABLED);
        assertThat(DebugAccessPolicy.getMode("disabled")).isEqualTo(DebugAccessPolicy.Mode.DISABLED);
    }

    // --- isDebugAllowed: DISABLED (the default / fail-closed case) -----

    @Test
    void disabledModeRejectsEveryPeerIncludingLocal() {
        assertThat(DebugAccessPolicy.isDebugAllowed("disabled", LOOPBACK_IP)).isFalse();
        assertThat(DebugAccessPolicy.isDebugAllowed("disabled", REMOTE_IP)).isFalse();
        assertThat(DebugAccessPolicy.isDebugAllowed("disabled", null)).isFalse();
    }

    @Test
    void unsetModeRejectsEveryPeer() {
        assertThat(DebugAccessPolicy.isDebugAllowed((String) null, LOOPBACK_IP)).isFalse();
    }

    // --- isDebugAllowed: ENABLED (legacy, opt-in only) ------------------

    @Test
    void enabledModeAllowsEveryPeer() {
        assertThat(DebugAccessPolicy.isDebugAllowed("enabled", LOOPBACK_IP)).isTrue();
        assertThat(DebugAccessPolicy.isDebugAllowed("enabled", REMOTE_IP)).isTrue();
        assertThat(DebugAccessPolicy.isDebugAllowed("enabled", null)).isTrue();
    }

    // --- isDebugAllowed: LOCAL -------------------------------------------

    @Test
    void localModeAllowsLoopback() {
        assertThat(DebugAccessPolicy.isDebugAllowed("local", LOOPBACK_IP)).isTrue();
    }

    @Test
    void localModeRejectsRemoteAddress() {
        assertThat(DebugAccessPolicy.isDebugAllowed("local", REMOTE_IP)).isFalse();
    }

    @Test
    void localModeFailsClosedWhenPeerAddressIsUnknown() {
        // An unknown/null remote IP must never be treated as local: it would otherwise let a
        // connection type that doesn't populate the peer address bypass the LOCAL restriction.
        assertThat(DebugAccessPolicy.isDebugAllowed("local", null)).isFalse();
        assertThat(DebugAccessPolicy.isDebugAllowed("local", new byte[0])).isFalse();
    }

    // --- isLocalAddress --------------------------------------------------

    @Test
    void isLocalAddressTrueForLoopback() {
        assertThat(DebugAccessPolicy.isLocalAddress(LOOPBACK_IP)).isTrue();
    }

    @Test
    void isLocalAddressFalseForDocumentationAddress() {
        assertThat(DebugAccessPolicy.isLocalAddress(REMOTE_IP)).isFalse();
    }

    @Test
    void isLocalAddressFalseForNullOrEmpty() {
        assertThat(DebugAccessPolicy.isLocalAddress(null)).isFalse();
        assertThat(DebugAccessPolicy.isLocalAddress(new byte[0])).isFalse();
    }

    @Test
    void isLocalAddressFalseForMalformedAddressBytes() {
        // Neither a valid IPv4 (4 bytes) nor IPv6 (16 bytes) length; InetAddress.getByAddress
        // throws UnknownHostException, which must be treated as non-local, not propagated.
        assertThat(DebugAccessPolicy.isLocalAddress(new byte[] { 1, 2, 3 })).isFalse();
    }
}
