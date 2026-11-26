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
#include "listening-socket.hh"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include "flexisip/flexisip-exception.hh"
#include "utils/sys-err.hh"

using namespace flexisip;

std::uint16_t flexisip::pickFreePort() {
	ReservedPort reservedPort{};
	return reservedPort.port();
}

void ListeningSocket::listenUntil(std::promise<std::uint16_t>&& portBarrier, std::promise<void>& barrier) {
	try {
		ReservedPort reservedPort{};
		reservedPort.listen();
		portBarrier.set_value(reservedPort.port());

		barrier.get_future().wait();

		// The socket is closed by the ReservedPort destructor.
	} catch (...) {
		// Report the failure to the thread waiting on the port barrier, so that the test fails with the
		// original error instead of an obscure broken-promise future error, then let the worker thread stop.
		portBarrier.set_exception(std::current_exception());
		throw;
	}
}

ReservedPort::ReservedPort() {
	struct sockaddr_in addr{};

	addr.sin_family = AF_INET;
	addr.sin_port = 0; // Let the kernel choose an ephemeral port.
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	mSocket = socket(AF_INET, SOCK_STREAM, 0);
	if (mSocket < 0) {
		throw FlexisipException{"Unable to create socket: " + SysErr{}.message()};
	}

	if (bind(mSocket, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
		release();
		throw FlexisipException{"Unable to bind: " + SysErr{}.message()};
	}

	struct sockaddr_in boundAddress{};
	socklen_t boundAddressLen = sizeof(boundAddress);
	if (getsockname(mSocket, reinterpret_cast<struct sockaddr*>(&boundAddress), &boundAddressLen) < 0) {
		release();
		throw FlexisipException{"Unable to read the bound port: " + SysErr{}.message()};
	}
	mPort = ntohs(boundAddress.sin_port);
}

ReservedPort::~ReservedPort() {
	release();
}

void ReservedPort::release() {
	if (mSocket >= 0) {
		close(mSocket);
		mSocket = -1;
	}
}

void ReservedPort::listen() const {
	if (::listen(mSocket, 1) < 0) {
		throw FlexisipException{"Unable to listen: " + SysErr{}.message()};
	}
}
