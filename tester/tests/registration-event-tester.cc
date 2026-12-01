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

#include "registration-events/server.hh"

#include <memory>
#include <string>

#include "linphone++/linphone.hh"

#include "sofia-sip/nta_stateless.h"

#include "flexisip/configmanager.hh"
#include "flexisip/registrar/registar-listeners.hh"
#include "flexisip/utils/sip-uri.hh"
#include "registrar/record.hh"
#include "sofia-wrapper/nta-agent.hh"
#include "sofia-wrapper/nta-outgoing-transaction.hh"
#include "sofia-wrapper/sip-header-private.hh"
#include "utils/client-core.hh"
#include "utils/contact-inserter.hh"
#include "utils/core-assert.hh"
#include "utils/random.hh"
#include "utils/redis-sync-access.hh"
#include "utils/server/proxy-server.hh"
#include "utils/server/redis-server.hh"
#include "utils/server/regevent-server.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"

using namespace std;
using namespace sofiasip;
using namespace std::string_literals;

namespace flexisip::tester {

class StubListener : public ContactUpdateListener {
public:
	void onRecordFound(const shared_ptr<Record>&) override {}
	void onError(const SipStatus&) override {}
	void onInvalid(const SipStatus&) override {}
	void onContactUpdated(const shared_ptr<ExtendedContact>&) override {}
};

// Check that a SUBSCRIBE without an Event header leads to Bad request
void badSubscriptionRequest() {
	Server proxy{{
	    {"module::RegEvent/enabled", "true"},
	}};
	proxy.start();

	stringstream request{};
	request << "SUBSCRIBE sip:service@example.org SIP/2.0\r\n"
	        << "From: <sip:me@example.org>;tag=4687829\r\n"
	        << "To: <sip:service@example.org>\r\n"
	        << "Call-ID: stub-id\r\n"
	        << "CSeq: 20 SUBSCRIBE\r\n";

	NtaAgent client{proxy.getRoot(), "sip:127.0.0.1:0"};
	auto transaction = client.createOutgoingTransaction(request.str(), "sip:127.0.0.1:"s + proxy.getFirstPort());

	CoreAssert{proxy}.iterateUpTo(5, [&transaction] { return transaction->isCompleted(); }, 1s).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 400);
}

/**
 * Tool for simulating a subscriber to a topic in the registrarDb.
 */
struct Subscriber {
	explicit Subscriber(const SipUri& aor, nta_message_f* onResponse, Random::StringGenerator& rsg)
	    : mSuRoot(make_shared<sofiasip::SuRoot>()), mClient(mSuRoot,
	                                                        "sip:" + aor.getUser() + "@127.0.0.1:0;transport=tcp",
	                                                        onResponse,
	                                                        reinterpret_cast<nta_agent_magic_t*>(this)),
	      mAor(aor.str()), mUri("sip:" + aor.getUser() + "@127.0.0.1:" + mClient.getFirstPort() + ";transport=tcp"),
	      mCallId(rsg.generate(10)), mFromTag(rsg.generate(10)), mTotalNotifyReceived(0), mToHeader(), mEvent("reg"),
	      mAccept("application/reginfo+xml") {}

	shared_ptr<sofiasip::NtaOutgoingTransaction> subscribe(string_view to, string_view destUri) {
		auto request = make_unique<MsgSip>();
		request->makeAndInsert<SipHeaderRequest>(sip_method_subscribe, to);
		request->makeAndInsert<SipHeaderFrom>(mAor, mFromTag);
		request->makeAndInsert<SipHeaderTo>(to);
		request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_subscribe);
		request->insertHeader(SipHeaderCallID{mCallId});
		request->makeAndInsert<SipHeaderMaxForwards>(70u);
		request->makeAndInsert<SipHeaderEvent>(mEvent);
		request->makeAndInsert<SipHeaderExpires>(10);
		request->makeAndInsert<SipHeaderContact>("<"s + mUri + ">");
		request->makeAndInsert<SipHeaderUserAgent>("NtaAgent-for-Flexisip-regression-tests");
		request->makeAndInsert<SipHeaderAccept>(mAccept);
		return mClient.createOutgoingTransaction(std::move(request), destUri);
	}

	shared_ptr<sofiasip::NtaOutgoingTransaction> unsubscribe(string_view to, string_view destUri) {
		auto request = make_unique<MsgSip>();
		request->makeAndInsert<SipHeaderRequest>(sip_method_subscribe, to);
		request->makeAndInsert<SipHeaderFrom>(mAor, mFromTag);
		request->makeAndInsert<SipHeaderTo>(mToHeader);
		request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_subscribe);
		request->insertHeader(SipHeaderCallID{mCallId});
		request->makeAndInsert<SipHeaderMaxForwards>(70u);
		request->makeAndInsert<SipHeaderEvent>(mEvent);
		request->makeAndInsert<SipHeaderExpires>(0);
		request->makeAndInsert<SipHeaderContact>("<"s + mUri + ">");
		request->makeAndInsert<SipHeaderUserAgent>("NtaAgent-for-Flexisip-regression-tests");
		request->makeAndInsert<SipHeaderAccept>(mAccept);
		return mClient.createOutgoingTransaction(std::move(request), destUri);
	}

	shared_ptr<sofiasip::SuRoot> mSuRoot;
	NtaAgent mClient;
	string mAor;
	string mUri;
	SipHeaderCallID mCallId;
	string mFromTag;
	int mTotalNotifyReceived;
	string mToHeader;
	string mEvent;
	string mAccept;
};

void wrongEventHeaderInSubscribeRequest() {
	auto random = tester::random::random();
	auto rsg = random.string();

	const auto suRoot = make_shared<sofiasip::SuRoot>();
	const auto configuration = make_shared<ConfigManager>();
	const auto registrarDb = make_shared<RegistrarDb>(suRoot, configuration);

	const string aorOfInterest{"sip:aor-of-interest@sip.example.org"};
	const auto topic = Record::Key{SipUri{aorOfInterest}, registrarDb->useGlobalDomain()};

	RegEventServer regEvent{registrarDb};

	Subscriber subscriber{SipUri{"sip:subscriber@sip.example.org"}, nullptr, rsg};
	subscriber.mEvent = "wrong-event";
	const auto subscriptionFromSubscriber = subscriber.subscribe(aorOfInterest, regEvent.getTransport().str());

	CoreAssert{regEvent.getCore(), suRoot, subscriber.mSuRoot}
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!subscriptionFromSubscriber->isCompleted());
		        FAIL_IF(subscriptionFromSubscriber->getStatus() != 489);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 0);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .assert_passed();
}

void wrongAcceptHeaderInSubscribeRequest() {
	auto random = tester::random::random();
	auto rsg = random.string();

	const auto suRoot = make_shared<sofiasip::SuRoot>();
	const auto configuration = make_shared<ConfigManager>();
	const auto registrarDb = make_shared<RegistrarDb>(suRoot, configuration);

	const string aorOfInterest{"sip:aor-of-interest@sip.example.org"};
	const auto topic = Record::Key{SipUri{aorOfInterest}, registrarDb->useGlobalDomain()};

	RegEventServer regEvent{registrarDb};

	Subscriber subscriber{SipUri{"sip:subscriber@sip.example.org"}, nullptr, rsg};
	subscriber.mAccept = "wrong-accept";
	const auto subscriptionFromSubscriber = subscriber.subscribe(aorOfInterest, regEvent.getTransport().str());

	CoreAssert{regEvent.getCore(), suRoot, subscriber.mSuRoot}
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!subscriptionFromSubscriber->isCompleted());
		        FAIL_IF(subscriptionFromSubscriber->getStatus() != 488);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 0);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .assert_passed();
}

/**
 * Test NOTIFY requests receipt when two subscribers are subscribing to the same topic.
 */
void multipleSubscribersToOneRecordKey() {
	auto random = tester::random::random();
	auto rsg = random.string();

	const auto suRoot = make_shared<sofiasip::SuRoot>();
	const auto configuration = make_shared<ConfigManager>();
	const auto registrarDb = make_shared<RegistrarDb>(suRoot, configuration);

	const string aorOfInterest{"sip:aor-of-interest@sip.example.org"};
	const auto topic = Record::Key{SipUri{aorOfInterest}, registrarDb->useGlobalDomain()};

	// Fill the Registrar DB with a topic ('AOR of interest').
	ContactInserter inserter{*registrarDb, make_shared<AcceptUpdatesListener>()};
	const auto deviceId = rsg.generate(25);
	inserter.withGruu(true).setExpire(10s).setAor(aorOfInterest).insert({.uniqueId = deviceId});

	RegEventServer regEvent{registrarDb};
	const auto regEventUri = regEvent.getTransport().str();

	const auto onSubscriberResponse = [](nta_agent_magic_t* magic, nta_agent_t* agent, msg_t* msg, sip_t* sip) {
		auto* subscriber = reinterpret_cast<Subscriber*>(magic);

		if (sip->sip_request and sip->sip_request->rq_method == sip_method_notify) subscriber->mTotalNotifyReceived++;

		if (subscriber->mToHeader.empty()) {
			sofiasip::Home home{};
			subscriber->mToHeader =
			    "<"s + url_as_string(home.home(), sip->sip_from->a_url) + ">;tag=" + sip->sip_from->a_tag;
		}

		nta_msg_treply(agent, msg, 200, "Notification received", TAG_END());
		return 0;
	};

	Subscriber subscriber{SipUri{"sip:subscriber@sip.example.org"}, onSubscriberResponse, rsg};
	const auto subscriptionFromSubscriber = subscriber.subscribe(aorOfInterest, regEventUri);
	Subscriber otherSubscriber{SipUri{"sip:other-subscriber@sip.example.org"}, onSubscriberResponse, rsg};
	const auto subscriptionFromOtherSubscriber = otherSubscriber.subscribe(aorOfInterest, regEventUri);

	CoreAssert asserter{regEvent.getCore(), suRoot, subscriber.mSuRoot, otherSubscriber.mSuRoot};
	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!subscriptionFromSubscriber->isCompleted());
		        FAIL_IF(subscriptionFromSubscriber->getStatus() != 200);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 1);
		        FAIL_IF(!subscriptionFromOtherSubscriber->isCompleted());
		        FAIL_IF(subscriptionFromOtherSubscriber->getStatus() != 200);
		        FAIL_IF(otherSubscriber.mTotalNotifyReceived != 1);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Add a new device to 'AOR of interest'.
	const auto newDeviceId = rsg.generate(25);
	inserter.insert({.uniqueId = newDeviceId});
	registrarDb->publish(topic, "");

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(subscriber.mTotalNotifyReceived != 2);
		        FAIL_IF(otherSubscriber.mTotalNotifyReceived != 2);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Replace subscription from 'subscriber' to topic.
	Subscriber subscriberBis{SipUri{"sip:subscriber@sip.example.org"}, onSubscriberResponse, rsg};
	// Ensure subscriberBis is in the same dialog as subscribe
	subscriberBis.mCallId = subscriber.mCallId;
	subscriberBis.mFromTag = subscriber.mFromTag;
	asserter.registerSteppable(subscriberBis.mSuRoot);
	const auto newSubscriptionFromSubscriber = subscriberBis.subscribe(aorOfInterest, regEventUri);

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!newSubscriptionFromSubscriber->isCompleted());
		        FAIL_IF(newSubscriptionFromSubscriber->getStatus() != 200);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 1);
		        FAIL_IF(otherSubscriber.mTotalNotifyReceived != 2);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Unsubscribe 'subscriber' from topic.
	const auto unsubscriptionFromSubscriber = subscriberBis.unsubscribe(aorOfInterest, regEventUri);

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!unsubscriptionFromSubscriber->isCompleted());
		        FAIL_IF(unsubscriptionFromSubscriber->getStatus() != 200);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 1);
		        FAIL_IF(otherSubscriber.mTotalNotifyReceived != 2);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Remove a device from 'AOR of interest'.
	inserter.setExpire(0s).insert({.uniqueId = newDeviceId});
	registrarDb->publish(topic, "");

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 1);
		        FAIL_IF(otherSubscriber.mTotalNotifyReceived != 3);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Unsubscribe 'other-subscriber' from topic.
	const auto unsubscriptionFromOtherSubscriber = otherSubscriber.unsubscribe(aorOfInterest, regEventUri);

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 1);
		        FAIL_IF(!unsubscriptionFromOtherSubscriber->isCompleted());
		        FAIL_IF(unsubscriptionFromOtherSubscriber->getStatus() != 200);
		        FAIL_IF(otherSubscriber.mTotalNotifyReceived != 3);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Remove last device of 'AOR of interest'.
	inserter.setExpire(0s).insert({.uniqueId = deviceId});
	registrarDb->publish(topic, "");

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 1);
		        FAIL_IF(otherSubscriber.mTotalNotifyReceived != 3);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .assert_passed();
}

void replaceSubscriptionWithOnlyOneSubscriber() {
	auto random = tester::random::random();
	auto rsg = random.string();

	const auto suRoot = make_shared<sofiasip::SuRoot>();
	const auto configuration = make_shared<ConfigManager>();
	const auto registrarDb = make_shared<RegistrarDb>(suRoot, configuration);

	const string aorOfInterest{"sip:aor-of-interest@sip.example.org"};
	const auto topic = Record::Key{SipUri{aorOfInterest}, registrarDb->useGlobalDomain()};

	// Fill the Registrar DB with a topic ('AOR of interest').
	ContactInserter inserter{*registrarDb, make_shared<AcceptUpdatesListener>()};
	const auto deviceId = rsg.generate(25);
	inserter.withGruu(true).setExpire(10s).setAor(aorOfInterest).insert({.uniqueId = deviceId});

	RegEventServer regEvent{registrarDb};
	const auto regEventUri = regEvent.getTransport().str();

	const auto onSubscriberResponse = [](nta_agent_magic_t* magic, nta_agent_t* agent, msg_t* msg, sip_t* sip) {
		auto* subscriber = reinterpret_cast<Subscriber*>(magic);

		if (sip->sip_request and sip->sip_request->rq_method == sip_method_notify) subscriber->mTotalNotifyReceived++;

		if (subscriber->mToHeader.empty()) {
			sofiasip::Home home{};
			subscriber->mToHeader =
			    "<"s + url_as_string(home.home(), sip->sip_from->a_url) + ">;tag=" + sip->sip_from->a_tag;
		}

		nta_msg_treply(agent, msg, 200, "Notification received", TAG_END());
		return 0;
	};

	Subscriber subscriber{SipUri{"sip:subscriber@sip.example.org"}, onSubscriberResponse, rsg};
	const auto subscriptionFromSubscriber = subscriber.subscribe(aorOfInterest, regEventUri);

	CoreAssert asserter{regEvent.getCore(), suRoot, subscriber.mSuRoot};
	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!subscriptionFromSubscriber->isCompleted());
		        FAIL_IF(subscriptionFromSubscriber->getStatus() != 200);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 1);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Add a new device to 'AOR of interest'.
	{
		const auto newDeviceId = rsg.generate(25);
		inserter.insert({.uniqueId = newDeviceId});
		registrarDb->publish(topic, "");
	}

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(subscriber.mTotalNotifyReceived != 2);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Replace subscription from 'subscriber' to topic.
	Subscriber subscriberBis{SipUri{"sip:subscriber@sip.example.org"}, onSubscriberResponse, rsg};
	subscriberBis.mCallId = subscriber.mCallId;
	asserter.registerSteppable(subscriberBis.mSuRoot);
	const auto newSubscriptionFromSubscriber = subscriberBis.subscribe(aorOfInterest, regEventUri);

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!newSubscriptionFromSubscriber->isCompleted());
		        FAIL_IF(newSubscriptionFromSubscriber->getStatus() != 200);
		        // A notification is sent on subscription replacement to terminate the old one.
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 1);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Add a new device to 'AOR of interest'.
	{
		const auto newDeviceId = rsg.generate(25);
		inserter.insert({.uniqueId = newDeviceId});
		registrarDb->publish(topic, "");
	}

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 2);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();

	// Unsubscribe 'subscriber' from topic.
	const auto unsubscriptionFromSubscriber = subscriberBis.unsubscribe(aorOfInterest, regEventUri);

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!unsubscriptionFromSubscriber->isCompleted());
		        FAIL_IF(unsubscriptionFromSubscriber->getStatus() != 200);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 3);
		        FAIL_IF(subscriberBis.mTotalNotifyReceived != 2);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .hard_assert_passed();
}

/**
 * Test the initialization of the RegEvent server.
 * * The server should only listen to the IP address specified in the "transport" parameter.
 */
void transportInitialization() {
	const auto suRoot = make_shared<SuRoot>();
	const auto configuration = make_shared<ConfigManager>();
	const auto registrarDb = make_shared<RegistrarDb>(suRoot, configuration);

	auto regeventSection = configuration->getRoot()->get<GenericStruct>("regevent-server");
	regeventSection->get<ConfigString>("transport")->set("sip:127.0.0.1:0;transport=tcp");
	const string aorOfInterest{"sip:aor-of-interest@sip.example.org"};
	const auto topic = Record::Key{SipUri{aorOfInterest}, registrarDb->useGlobalDomain()};

	RegistrationEvent::Server regEvent{suRoot, configuration, registrarDb};
	regEvent.init();

	const auto tcpPort = to_string(regEvent.getTcpPort());
	const auto serverUri = "sip:127.0.0.1:" + tcpPort + ";transport=tcp";

	auto random = tester::random::random();
	auto rsg = random.string();

	// Fill the Registrar DB with a topic ('AOR of interest').
	ContactInserter inserter{*registrarDb, make_shared<AcceptUpdatesListener>()};
	const auto deviceId = rsg.generate(25);
	inserter.withGruu(true).setExpire(10s).setAor(aorOfInterest).insert({.uniqueId = deviceId});

	const auto onSubscriberResponse = [](nta_agent_magic_t* magic, nta_agent_t* agent, msg_t* msg, sip_t* sip) {
		auto* subscriber = reinterpret_cast<Subscriber*>(magic);

		if (sip->sip_request and sip->sip_request->rq_method == sip_method_notify) subscriber->mTotalNotifyReceived++;

		if (subscriber->mToHeader.empty()) {
			sofiasip::Home home{};
			subscriber->mToHeader =
			    "<"s + url_as_string(home.home(), sip->sip_from->a_url) + ">;tag=" + sip->sip_from->a_tag;
		}

		nta_msg_treply(agent, msg, 200, "Notification received", TAG_END());
		return 0;
	};
	Subscriber subscriber{SipUri{"sip:subscriber@sip.example.org"}, onSubscriberResponse, rsg};

	CoreAssert asserter{suRoot, subscriber.mSuRoot};
	const auto subscriptionFromSubscriber = subscriber.subscribe(aorOfInterest, serverUri);
	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!subscriptionFromSubscriber->isCompleted());
		        FAIL_IF(subscriptionFromSubscriber->getStatus() != 200);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 1);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .assert_passed();

	// Unsubscribe 'subscriber' from topic.
	const auto unsubscriptionFromSubscriber = subscriber.unsubscribe(aorOfInterest, serverUri);
	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!unsubscriptionFromSubscriber->isCompleted());
		        FAIL_IF(unsubscriptionFromSubscriber->getStatus() != 200);
		        FAIL_IF(subscriber.mTotalNotifyReceived != 1);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .assert_passed();

	// Test another IP address, the subscription must not succeed
	const auto serverUriWrongAddress = "sip:127.0.0.2:" + tcpPort + ";transport=tcp";
	const auto subscriptionWrongAddress = subscriber.subscribe(aorOfInterest, serverUriWrongAddress);
	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!subscriptionWrongAddress->isCompleted());
		        FAIL_IF(subscriptionWrongAddress->getStatus() != 503);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .assert_passed();

	// Currently, "stop()" always  returns nullptr
	std::ignore = regEvent.stop();
}

/**
 * Test that two subscribers in distinct dialogs but sharing the same From URI both receive reginfo
 * notifications when a new contact is added and a Redis PUBLISH is simulated.
 *
 * This test uses a Redis-backed RegistrarDB and the RegEvent server. The Redis PUBLISH is sent from an
 * external client, as another Flexisip instance would do.
 */
void multipleSubscribersWithRedisPublish() {
	auto random = tester::random::random();
	auto rsg = random.string();

	SLOGD << "1. Start Redis.";
	RedisServer redis{};

	SLOGD << "2. Configure RegistrarDB to use Redis.";
	const auto suRoot = make_shared<sofiasip::SuRoot>();
	const auto configuration = make_shared<ConfigManager>();
	configuration->getRoot()
	    ->get<GenericStruct>("module::Registrar")
	    ->get<ConfigValue>("db-implementation")
	    ->set("redis");
	configuration->getRoot()
	    ->get<GenericStruct>("module::Registrar")
	    ->get<ConfigValue>("redis-server-domain")
	    ->set("localhost");
	configuration->getRoot()
	    ->get<GenericStruct>("module::Registrar")
	    ->get<ConfigValue>("redis-server-port")
	    ->set(to_string(redis.port()));
	const auto registrarDb = make_shared<RegistrarDb>(suRoot, configuration);

	CoreAssert{suRoot}.iterateUpTo(10, [&] { return LOOP_ASSERTION(registrarDb->isWritable()); }).assert_passed();

	SLOGD << "3. Populate the RegistrarDB with a user.";
	const string aorOfInterest{"sip:user@example.org"};
	const auto topic = Record::Key{SipUri{aorOfInterest}, registrarDb->useGlobalDomain()};
	ContactInserter inserter{*registrarDb, make_shared<AcceptUpdatesListener>()};
	inserter.withGruu(true).setExpire(100s).setAor(aorOfInterest).insert({.uniqueId = rsg.generate(25)});
	CoreAssert{suRoot}.iterateUpTo(10, [&] { return LOOP_ASSERTION(inserter.finished()); }).assert_passed();

	SLOGD << "4. Create the RegEvent server backed by the Redis RegistrarDB.";
	RegEventServer regEvent{registrarDb};
	const auto regEventUri = regEvent.getTransport().str();

	SLOGD << "5. Create two subscribers in distinct dialogs but with the same From URI.";
	const auto onSubscriberResponse = [](nta_agent_magic_t* magic, nta_agent_t* agent, msg_t* msg, sip_t* sip) {
		auto* subscriber = reinterpret_cast<Subscriber*>(magic);

		if (sip->sip_request and sip->sip_request->rq_method == sip_method_notify) subscriber->mTotalNotifyReceived++;

		if (subscriber->mToHeader.empty()) {
			sofiasip::Home home{};
			subscriber->mToHeader =
			    "<"s + url_as_string(home.home(), sip->sip_from->a_url) + ">;tag=" + sip->sip_from->a_tag;
		}

		nta_msg_treply(agent, msg, 200, "Notification received", TAG_END());
		return 0;
	};

	Subscriber subscriberA{SipUri{"sip:subscriber@example.org"}, onSubscriberResponse, rsg};
	const auto subscriptionFromSubscriberA = subscriberA.subscribe(aorOfInterest, regEventUri);
	Subscriber subscriberB{SipUri{"sip:subscriber@example.org"}, onSubscriberResponse, rsg};
	const auto subscriptionFromSubscriberB = subscriberB.subscribe(aorOfInterest, regEventUri);

	SLOGD << "6. Both subscribers should receive the initial reginfo (1 NOTIFY each).";
	CoreAssert asserter{regEvent.getCore(), suRoot, subscriberA.mSuRoot, subscriberB.mSuRoot};
	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!subscriptionFromSubscriberA->isCompleted());
		        FAIL_IF(subscriptionFromSubscriberA->getStatus() != 200);
		        FAIL_IF(subscriberA.mTotalNotifyReceived != 1);
		        FAIL_IF(!subscriptionFromSubscriberB->isCompleted());
		        FAIL_IF(subscriptionFromSubscriberB->getStatus() != 200);
		        FAIL_IF(subscriberB.mTotalNotifyReceived != 1);
		        return ASSERTION_PASSED();
	        },
	        5s)
	    .hard_assert_passed();

	SLOGD << "7. Add a new contact and simulate a Redis PUBLISH (as another Flexisip instance would).";
	inserter.insert({.uniqueId = rsg.generate(25)});
	asserter.iterateUpTo(10, [&] { return LOOP_ASSERTION(inserter.finished()); }).assert_passed();

	RedisSyncContext ctx{redisConnect("localhost", redis.port())};
	ctx.command("PUBLISH %s %s", topic.asString().c_str(), "new-device");

	SLOGD << "8. Both subscribers should receive the updated reginfo (2 NOTIFYs each).";
	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(subscriberA.mTotalNotifyReceived != 2);
		        FAIL_IF(subscriberB.mTotalNotifyReceived != 2);
		        return ASSERTION_PASSED();
	        },
	        5s)
	    .hard_assert_passed();

	// Unsubscribe both subscribers from the topic.
	const auto unsubscriptionFromSubscriberA = subscriberA.unsubscribe(aorOfInterest, regEventUri);
	const auto unsubscriptionFromSubscriberB = subscriberB.unsubscribe(aorOfInterest, regEventUri);

	asserter
	    .iterateUpTo(
	        32,
	        [&]() {
		        FAIL_IF(!unsubscriptionFromSubscriberA->isCompleted());
		        FAIL_IF(unsubscriptionFromSubscriberA->getStatus() != 200);
		        FAIL_IF(!unsubscriptionFromSubscriberB->isCompleted());
		        FAIL_IF(unsubscriptionFromSubscriberB->getStatus() != 200);
		        return ASSERTION_PASSED();
	        },
	        5s)
	    .hard_assert_passed();
}

namespace {

TestSuite _{
    "regevent",
    {
        CLASSY_TEST(badSubscriptionRequest),
        CLASSY_TEST(wrongEventHeaderInSubscribeRequest),
        CLASSY_TEST(wrongAcceptHeaderInSubscribeRequest),
        CLASSY_TEST(multipleSubscribersToOneRecordKey),
        CLASSY_TEST(replaceSubscriptionWithOnlyOneSubscriber),
        CLASSY_TEST(transportInitialization),
        CLASSY_TEST(multipleSubscribersWithRedisPublish),
    },
    SuiteDuration::Short,
};

}
} // namespace flexisip::tester
