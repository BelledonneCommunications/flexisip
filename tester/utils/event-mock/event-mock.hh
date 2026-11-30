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

#include <functional>
#include <memory>
#include <string>

#include "flexisip/event.hh"
#include "flexisip/sofia-wrapper/msg-sip.hh"
#include "transaction/incoming-transaction.hh"

class Agent;

namespace flexisip::tester {

class MockIncomingTransaction : public IncomingTransaction {
public:
	MockIncomingTransaction(std::shared_ptr<Agent> agent);

	void send(const std::shared_ptr<MsgSip>& msg, url_string_t const*, tag_type_t, tag_value_t, ...) override;
	void reply(const std::shared_ptr<MsgSip>&, int status, char const* phrase, tag_type_t, tag_value_t, ...) override;

	int getStatus() const {
		return mStatus;
	}
	const std::string& getResponse() const {
		return mResponse;
	}

private:
	int mStatus{};
	std::string mResponse{};
};

enum class RequestState {
	STARTED,
	SUSPENDED,
	TERMINATED,
};

class MockRequestSipEvent : public RequestSipEvent {
public:
	using RequestSipEvent::RequestSipEvent;

	void setCurModule(std::weak_ptr<Module> module) {
		mCurrModule = module;
	}

	std::function<RequestState()> trackState() {
		return std::function([exist = std::weak_ptr(mExist), this]() {
			if (!exist.lock()) return RequestState::TERMINATED;
			switch (mState) {
				case State::STARTED:
					return RequestState::STARTED;
				case State::SUSPENDED:
					return RequestState::SUSPENDED;
				case State::TERMINATED:
				default:
					return RequestState::TERMINATED;
			}
		});
	}

private:
	struct LifetimeToken {};
	std::shared_ptr<LifetimeToken> mExist = std::make_shared<LifetimeToken>();
};

class MockResponseSipEvent : public ResponseSipEvent {
public:
	using ResponseSipEvent::ResponseSipEvent;

	void setCurModule(std::weak_ptr<Module> module) {
		mCurrModule = module;
	}
};

struct RequestProcessingResult {
	RequestState mRequestState{RequestState::STARTED};
	std::shared_ptr<MockIncomingTransaction> mIncoming;
	std::unique_ptr<RequestSipEvent> mReturnedEvent;
};

RequestProcessingResult
processRequest(std::shared_ptr<Agent> agent, const std::string& moduleRole, const std::string& request);

RequestProcessingResult createDummyRequestResult(std::shared_ptr<Agent> agent, const std::string& request);

std::unique_ptr<ResponseSipEvent>
processResponse(RequestProcessingResult& requestResult, const std::string& moduleRole, const std::string& response);

} // namespace flexisip::tester