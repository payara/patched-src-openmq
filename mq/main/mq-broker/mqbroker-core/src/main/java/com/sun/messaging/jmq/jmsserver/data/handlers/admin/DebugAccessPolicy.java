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

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;

import com.sun.messaging.jmq.jmsserver.Globals;
import com.sun.messaging.jmq.jmsserver.config.BrokerConfig;

/**
 * Decides whether an incoming JMX{@literal /}admin {@code DEBUG} message (packet type
 * {@code MessageType.DEBUG}) may be processed.
 *
 * <p>{@link DebugHandler} exposes operations intended only for interactive diagnosis by a
 * developer or support engineer at the console: updating arbitrary broker properties
 * ({@code update bkr}), dumping arbitrary broker state to a client-chosen file path
 * ({@code dump ...}), killing connections, injecting faults, running a forced GC, and more.
 * Historically it has been reachable, unauthorized beyond ordinary admin credentials, by
 * any client able to authenticate to the admin service &#8212; including over the network, and
 * including with the well-known default {@code admin}/{@code admin} credentials. Combining the
 * property-update and file-dump operations allows a remote, authenticated admin client to
 * write a JSP file into the application server's web document root and achieve remote code
 * execution (CVE-2026-96670).
 *
 * <p>This class centralizes the decision of whether DEBUG is allowed at all, controlled by
 * the {@value #PROP_MODE} broker property:
 * <ul>
 * <li>{@link Mode#DISABLED} (the default): DEBUG is always refused.</li>
 * <li>{@link Mode#LOCAL}: DEBUG is only allowed when the peer address is this host's own
 * loopback or one of its network interface addresses. An address that cannot be determined
 * is treated as remote (fail closed).</li>
 * <li>{@link Mode#ENABLED}: DEBUG is allowed unconditionally, matching behavior prior to this
 * fix. This is provided only for environments with existing tooling that depends on it, and
 * should not be used on a broker reachable from an untrusted network.</li>
 * </ul>
 *
 * <p>Note that "local" is a weaker boundary than it may appear: a port forwarder or proxy
 * running on the same host as the broker (for example an SSH tunnel) makes a remote client's
 * traffic appear to originate from loopback. Operators who change the default MQ
 * administrative credentials and still want diagnostic access should prefer {@code LOCAL}
 * over {@code ENABLED}, but should not treat it as a substitute for not exposing the
 * administrative port to untrusted networks.
 *
 * <p>The mode is read <b>once, when the broker initializes</b> (see {@link #initialize()}) and
 * is not re-read afterwards, so it cannot be changed at runtime. In addition,
 * {@value #PROP_MODE} is on the remote-update denylist ({@code UpdateBrokerPropsHandler} and
 * {@code DebugHandler}'s {@code update bkr}), so it cannot be persisted through the admin
 * protocol for a later restart either. It must be set locally in {@code config.properties}
 * (or as a {@code -D} system property) by an operator with access to the broker host.
 *
 * <p>The {@code (String, byte[])} overload takes the property value as a plain {@code String}
 * rather than a {@code BrokerConfig}: {@code BrokerConfig} can only be constructed against a
 * running broker instance (it loads files from the instance directory), which would make this
 * class impractical to unit test.
 */
public final class DebugAccessPolicy {

    /** Broker property controlling whether the DEBUG admin message is processed. */
    public static final String PROP_MODE = "imq.admin.debug.mode";

    private static final Mode DEFAULT_MODE = Mode.DISABLED;

    public enum Mode {
        DISABLED, LOCAL, ENABLED;

        static Mode fromPropertyValue(String value) {
            if (value == null) {
                return DEFAULT_MODE;
            }
            for (Mode m : values()) {
                if (m.name().equalsIgnoreCase(value.trim())) {
                    return m;
                }
            }
            return DEFAULT_MODE;
        }
    }

    private DebugAccessPolicy() {
    }

    /**
     * @param modePropertyValue the raw value of {@value #PROP_MODE} (for example from
     * {@code Globals.getConfig().getProperty(PROP_MODE)}), or {@code null} if unset.
     * @return the configured mode, or {@link #DEFAULT_MODE} if unset or unrecognized.
     */
    public static Mode getMode(String modePropertyValue) {
        return Mode.fromPropertyValue(modePropertyValue);
    }

    /** The mode captured by {@link #initialize()}; {@code null} until the broker has initialized. */
    private static volatile Mode startupMode;

    /**
     * Captures {@value #PROP_MODE} from the broker configuration. Called once while the broker
     * initializes its admin handlers, before it accepts any client connection. The captured
     * value is what {@link #isDebugAllowed(byte[])} enforces for the life of the broker, even if
     * the live configuration is modified later.
     */
    public static void initialize() {
        BrokerConfig config = Globals.getConfig();
        initialize(config == null ? null : config.getProperty(PROP_MODE));
    }

    /** Test seam for {@link #initialize()}: captures the given raw property value. */
    static void initialize(String modePropertyValue) {
        startupMode = getMode(modePropertyValue);
    }

    /**
     * @return the mode captured at startup. If {@link #initialize()} has not run yet (it
     * always does before any admin message can be received) this initializes it on first use.
     */
    static Mode getStartupMode() {
        Mode mode = startupMode;
        if (mode == null) {
            synchronized (DebugAccessPolicy.class) {
                if (startupMode == null) {
                    initialize();
                }
                mode = startupMode;
            }
        }
        return mode;
    }

    /**
     * Convenience overload that applies the mode captured at broker startup.
     *
     * @param remoteIP the peer's raw IP address bytes (as returned by
     * {@code IMQConnection.getRemoteIP()}), or {@code null}/empty if unknown.
     * @return {@code true} if a DEBUG message from this peer should be processed.
     */
    public static boolean isDebugAllowed(byte[] remoteIP) {
        return isDebugAllowed(getStartupMode(), remoteIP);
    }

    private static boolean isDebugAllowed(Mode mode, byte[] remoteIP) {
        switch (mode) {
        case ENABLED:
            return true;
        case LOCAL:
            return isLocalAddress(remoteIP);
        case DISABLED:
        default:
            return false;
        }
    }

    /**
     * @param modePropertyValue the raw value of {@value #PROP_MODE}, or {@code null} if unset.
     * @param remoteIP the peer's raw IP address bytes (as returned by
     * {@code IMQConnection.getRemoteIP()}), or {@code null}/empty if unknown.
     * @return {@code true} if a DEBUG message from this peer should be processed.
     */
    public static boolean isDebugAllowed(String modePropertyValue, byte[] remoteIP) {
        return isDebugAllowed(getMode(modePropertyValue), remoteIP);
    }

    /**
     * @return {@code true} only if {@code remoteIP} resolves to the loopback address or to an
     * address bound to one of this host's own network interfaces. Anything that cannot be
     * resolved this way &#8212; a null/empty array, or a lookup failure &#8212; is treated as
     * non-local, so that a configuration or environment error fails closed rather than open.
     */
    static boolean isLocalAddress(byte[] remoteIP) {
        if (remoteIP == null || remoteIP.length == 0) {
            return false;
        }
        try {
            InetAddress addr = InetAddress.getByAddress(remoteIP);
            if (addr.isLoopbackAddress()) {
                return true;
            }
            return NetworkInterface.getByInetAddress(addr) != null;
        } catch (UnknownHostException | SocketException e) {
            return false;
        }
    }
}
