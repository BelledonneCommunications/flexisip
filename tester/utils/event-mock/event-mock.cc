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

#include "event-mock.hh"

#include "agent.hh"
#include "flexisip/module.hh"
#include "transaction/outgoing-transaction.hh"

using namespace std;

namespace flexisip::tester {
MockIncomingTransaction::MockIncomingTransaction(std::shared_ptr<Agent> agent) : IncomingTransaction(agent) {}

void MockIncomingTransaction::send(
    const std::shared_ptr<MsgSip>& msg, url_string_t const*, tag_type_t, tag_value_t, ...) {
	const auto* sip = msg->getSip();
	const auto* status = sip ? sip->sip_status : nullptr;
	mStatus = status ? status->st_status : 0;
	mResponse = msg->msgAsString();
}

void MockIncomingTransaction::reply(
    const std::shared_ptr<MsgSip>&, int status, char const* phrase, tag_type_t, tag_value_t, ...) {
	mStatus = status;
	mResponse = phrase;
}

RequestProcessingResult processRequest(shared_ptr<Agent> agent, const string& moduleRole, const string& request) {
	RequestProcessingResult result{};
	result.mIncoming = make_shared<MockIncomingTransaction>(agent);
	auto ev = make_unique<MockRequestSipEvent>(static_pointer_cast<IncomingAgent>(result.mIncoming),
	                                           make_shared<MsgSip>(0, request), nullptr);
	auto module = agent->findModuleByRole(moduleRole);
	ev->setCurModule(module);
	auto trackState = ev->trackState();
	result.mReturnedEvent = module->processRequest(std::move(ev));
	// update state
	result.mRequestState = trackState();
	return result;
}

RequestProcessingResult createDummyRequestResult(shared_ptr<Agent> agent, const string& request) {
	RequestProcessingResult result{};
	result.mIncoming = make_shared<MockIncomingTransaction>(agent);
	result.mReturnedEvent = make_unique<RequestSipEvent>(result.mIncoming, make_shared<MsgSip>(0, request), nullptr);
	result.mReturnedEvent->createOutgoingTransaction();
	return result;
}

unique_ptr<ResponseSipEvent>
processResponse(RequestProcessingResult& requestResult, const string& moduleRole, const string& response) {
	auto outgoingTransaction = requestResult.mReturnedEvent->getOutgoingTransaction();
	auto ev = make_unique<MockResponseSipEvent>(outgoingTransaction, make_shared<MsgSip>(0, response), nullptr);
	auto module = requestResult.mIncoming->getAgent().lock()->findModuleByRole(moduleRole);
	ev->setCurModule(module);
	ev->setIncomingAgent(requestResult.mIncoming);
	return module->processResponse(std::move(ev));
}
} // namespace flexisip::tester
