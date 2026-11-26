/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2021  Belledonne Communications SARL, All rights reserved.

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#pragma once

#include <cstdint>
#include <future>

namespace flexisip {

/**
 * Open a raw listening socket that never answers, only used to test timeout on TLS connection.
 */
class ListeningSocket {
public:
	/**
	 * Listen on a kernel-chosen ephemeral port of the loopback interface, publish that port through 'portBarrier'
	 * as soon as it is bound, then block until 'barrier' is set.
	 * The socket is deliberately not answering anything so that connections to it time out.
	 */
	static void listenUntil(std::promise<std::uint16_t>&& portBarrier, std::promise<void>& barrier);
};

/**
 * Hold a TCP port by binding it without listening, so that any connection attempt to it is deterministically
 * refused. Useful to test connection failures without relying on a fixed port.
 */
class ReservedPort {
public:
	/** Bind 127.0.0.1 on a kernel-chosen ephemeral port. */
	ReservedPort();

	/** Close the socket, making the port available again. */
	~ReservedPort();

	ReservedPort(const ReservedPort&) = delete;
	ReservedPort& operator=(const ReservedPort&) = delete;

	std::uint16_t port() const noexcept {
		return mPort;
	}

	/** Close the socket early, before the destructor runs. */
	void release();

	/**
	 * Make the bound socket listen for incoming connections, without ever accepting or answering them, so that
	 * clients connected to it time out.
	 */
	void listen() const;

private:
	int mSocket{-1};
	std::uint16_t mPort{0};
};

/**
 * Pick a free TCP port on 127.0.0.1 by binding it and closing the socket.
 * The port can be stolen by another process before it is actually bound again by the caller.
 */
std::uint16_t pickFreePort();
} // namespace flexisip
