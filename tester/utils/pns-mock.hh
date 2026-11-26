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

#include <string>

#include "server/http2/http2-server.hh"

namespace ssl = boost::asio::ssl;

namespace flexisip {
namespace pushnotification {

/**
 * A simple HTTP2/2 server with the only purpose of mocking Push Notification Service for testing.
 * It always listens on a kernel-chosen ephemeral port: use getPort() to know where to point the clients.
 */
class PnsMock {
public:
	PnsMock();
	~PnsMock() {
		stop();
	}

	/**
	 * Start the server, answering every request with the same code and body passed as parameters.
	 *
	 * @param code The HTTP status code to return.
	 * @param body The response body to return.
	 * @param reqBodyPattern Match the received request against this regex pattern.
	 * @param timeout Simulate a response timeout if set to true.
	 * @param port Only set it when serving on a port previously generated at random (e.g. ReservedPort) and
	 * on which a client has already been built.
	 *
	 * @return False if the server could not be started.
	 */
	bool serve(int code,
	           const std::string& body,
	           const std::string& reqBodyPattern,
	           bool timeout = false,
	           const std::string& port = "0");

	/**
	 * Stop the server and release the listening port.
	 */
	void stop();

	/**
	 * Tell whether the request received before stop() matched the reqBodyPattern given to serve().
	 */
	bool patternMatched() const {
		return mPatternMatched;
	}

	/**
	 * Register a raw request handler. Must be called before serve()/serveAsync().
	 */
	void onPushRequest(tester::http_mock::server::RequestCb cb);

	/**
	 * Low-level start of the server, to be used with onPushRequest() when the default request handling of serve()
	 * doesn't fit.
	 * @param port The port to listen on. Only set it to serve on a port previously generated (e.g. ReservedPort),
	 * when a client has already been built on it.
	 */
	bool serveAsync(const std::string& port = "0");

	/**
	 * The port the server is listening on, empty string if it is not listening.
	 * Only meaningful after serve()/serveAsync() succeeded.
	 */
	std::string getPort() const;

private:
	/**
	 * Build a request handler answering with the given code and body, and checking the request against
	 * reqBodyPattern.
	 */
	tester::http_mock::server::RequestCb handleRequest(int code,
	                                                   const std::string& body,
	                                                   const std::string& reqBodyPattern,
	                                                   bool timeout);

	tester::http_mock::server::Http2 mServer{};
	ssl::context mCtx;
	bool mPatternMatched{};
};

} // namespace pushnotification
} // namespace flexisip
