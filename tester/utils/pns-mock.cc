/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2026 Belledonne Communications SARL, All rights reserved.

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include "pns-mock.hh"

#include <regex>
#include <thread>

#include "bc-utils.hh"
#include "flexisip/logmanager.hh"

using namespace std;
using namespace boost::asio::ssl;
using namespace flexisip::tester;
using namespace flexisip::tester::http_mock;

namespace flexisip::pushnotification {

PnsMock::PnsMock() : mCtx(ssl::context::tls) {
	mCtx.use_private_key_file(bcTesterRes("cert/self.signed.key.test.pem"), context::pem);
	mCtx.use_certificate_chain_file(bcTesterRes("cert/self.signed.cert.test.pem"));
}

bool PnsMock::serve(int code,
                    const string& body,
                    const string& reqBodyPattern,
                    bool timeout,
                    const string& port) {
	onPushRequest(handleRequest(code, body, reqBodyPattern, timeout));
	return serveAsync(port);
}

server::RequestCb
PnsMock::handleRequest(int code, const string& body, const string& reqBodyPattern, bool timeout) {
	return [this, code, body, reqBodyPattern, timeout](const server::Request& req, const server::Response& res) {
		req.onData([this, reqBodyPattern](const uint8_t* data, std::size_t len) {
			if (len > 0) {
				string body{reinterpret_cast<const char*>(data), len};
				regex bodyRegex(reqBodyPattern, regex::ECMAScript);
				mPatternMatched = regex_search(body, bodyRegex);
				if (!mPatternMatched) SLOGE << "Body is different, actual body : \n" << body;
			}
		});
		res.writeHead(code);
		if (timeout) {
			this_thread::sleep_for(3s);
		}
		res.send(body);
	};
}

void PnsMock::onPushRequest(server::RequestCb cb) {
	mServer.handle("/fcm/send", cb);
	mServer.handle("/v1/projects/sample-project/messages:send", cb);
	mServer.handle("/3/device/", cb);
	mServer.handle("/generic", cb);
	mServer.handle("/flexiapi/push_notification", cb);
}

bool PnsMock::serveAsync(const std::string& port) {
	boost::system::error_code ec{};

	if (mServer.listenAndServe(ec, mCtx, "127.0.0.1", port)) {
		LOGE_CTX("PnsMock") << "error: " << ec.message();
		return false;
	}
	return true;
}

std::string PnsMock::getPort() const {
	const auto ports = mServer.getPorts();
	return ports.empty() ? "" : to_string(ports.front());
}

void PnsMock::stop() {
	mServer.stop();
	mServer.join();
}

} // namespace flexisip::pushnotification
