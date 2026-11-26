/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2026 Belledonne Communications SARL, All rights reserved.

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#pragma once

#include <chrono>
#include <memory>
#include <string>

#include "pushnotification/client.hh"
#include "pushnotification/generic/generic-http2-client.hh"
#include "utils/pns-mock.hh"

using namespace std::chrono_literals;

namespace flexisip::pushnotification::pn_tester {

enum ExpectedResult {
	Success,
	Timeout,
};

/**
 * Common method to run a push test against an already-started mock.
 * Send the push notification and wait until the request state is "Successful" or "Failed".
 */
static void startPushTest(const std::shared_ptr<sofiasip::SuRoot>& root,
                          Client& client,
                          const std::shared_ptr<Request>& request,
                          PnsMock& mock,
                          Request::State expectedFinalState,
                          bool timeout) {
	if (timeout) client.setRequestTimeout(2s);
	// Send the push notification and wait until the request state is "Successful" or "Failed"
	client.sendPush(request);
	sofiasip::Timer timer{root, 50ms};
	auto beforePlus2 = std::chrono::system_clock::now() + 2s;
	timer.setForEver([&request, &beforePlus2, &timeout, &root]() {
		if (request->getState() == Request::State::Successful || request->getState() == Request::State::Failed) {
			su_root_break(root->getCPtr());
		} else if (beforePlus2 < std::chrono::system_clock::now() && !timeout) {
			SLOGW << "Test without timeout did not update request state";
			su_root_break(root->getCPtr());
		}
	});
	su_root_run(root->getCPtr());

	// NgHttp2 server normally don't stop until all connections are closed
	mock.stop();

	// Client (Firebase or Apple) onResponse/onError is called and response status is well managed
	BC_ASSERT_TRUE(request->getState() == expectedFinalState);

	// Mock server received a body matching reqBodyPattern, checked only if it's not a timeout case
	if (!timeout) {
		BC_ASSERT_TRUE(mock.patternMatched() == true);
	}
}

/**
 * Common method to run a test for the generic pusher
 */
template <const ExpectedResult expectedResult>
void startGenericPushTest(const std::shared_ptr<sofiasip::SuRoot>& root,
                          PushType pType,
                          const std::shared_ptr<PushInfo>& pushInfo,
                          PnsMock& mock,
                          GenericHttp2Client& genericHttp2Client) {
	genericHttp2Client.enableInsecureTestMode();

	auto request = genericHttp2Client.makeRequest(pType, pushInfo);

	constexpr auto timeout = expectedResult == Timeout;
	startPushTest(root, genericHttp2Client, request, mock,
	              timeout ? Request::State::Failed : Request::State::Successful, timeout);
}

} // namespace flexisip::pushnotification::pn_tester
