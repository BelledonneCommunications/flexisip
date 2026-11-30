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

#include <csignal>
#include <fstream>
#include <sstream>
#include <string>

#include "belle-sip/belle-sip.h"

#include "agent.hh"
#include "event-mock/event-mock.hh"
#include "flexisip/module-registrar.hh"
#include "flexisip/registrar/registar-listeners.hh"
#include "registrar/binding-parameters.hh"
#include "registrar/extended-contact.hh"
#include "registrar/record.hh"
#include "registrar/registrar-db.hh"
#include "registrardb-internal.hh"
#include "registrardb-redis.hh"
#include "sofia-wrapper/nta-agent.hh"
#include "sofia-wrapper/sip-header-private.hh"
#include "transaction/outgoing-transaction.hh"
#include "utils/asserts.hh"
#include "utils/bc-utils.hh"
#include "utils/belle-sip/agent.hh"
#include "utils/client-builder.hh"
#include "utils/client-core.hh"
#include "utils/contact-inserter.hh"
#include "utils/core-assert.hh"
#include "utils/listeners.hh"
#include "utils/server/proxy-server.hh"
#include "utils/server/redis-server.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"
#include "utils/tmp-dir.hh"

using namespace std;
using namespace std::chrono;
using namespace sofiasip;

namespace flexisip::tester {
namespace {

int responseReceived = 0;
int expectedResponseReceived = 0;
int notSoRandomId = 0;
int doneBindings = 0;
int expectedDoneBindings = 0;
int fetchingDone = 0;
int expectedFetchingDone = 0;

class RegisterBindListener : public ContactUpdateListener {
public:
	RegisterBindListener(const string& user) : mExpectedUser(user) {}
	void onRecordFound(const shared_ptr<Record>&) override {
		doneBindings++;
	}
	void onError(const SipStatus&) override {
		BC_FAIL("Only onRecordFound must be called.");
	}
	void onInvalid(const SipStatus&) override {
		stringstream debugStream{};
		debugStream << "Unexpected call to onInvalid while trying to bind user : " << mExpectedUser;
		bc_assert(__FILE__, __LINE__, false, debugStream.str().c_str());
	}
	void onContactUpdated(const shared_ptr<ExtendedContact>& ec) override {
		stringstream debugStream{};
		debugStream << "contact " << *ec << " unexpectedly updated while trying to bind user : " << mExpectedUser;
		bc_assert(__FILE__, __LINE__, false, debugStream.str().c_str());
	}

private:
	string mExpectedUser;
};

class RegisterFetchListener : public ContactUpdateListener {
public:
	RegisterFetchListener(int expectedNumberOfContact, const string& mustBePresentUuid = "")
	    : mExpectedNumberOfContact(expectedNumberOfContact), mMustBePresentUuid{mustBePresentUuid} {};

	void onRecordFound(const shared_ptr<Record>& r) override {
		fetchingDone++;
		if (!r) {
			BC_FAIL("At least one record must be found.");
			return;
		}
		const auto& extendedContactList = r->getExtendedContacts();
		if (extendedContactList.size() != static_cast<usize_t>(mExpectedNumberOfContact)) {
			stringstream msg{};
			msg << "Expected " << mExpectedNumberOfContact << " contact but found " << extendedContactList.size()
			    << " in " << *r;
			bc_assert(__FILE__, __LINE__, false, msg.str().c_str());
		}
		if (!mMustBePresentUuid.empty()) {
			const auto isPresent = any_of(extendedContactList.begin(), extendedContactList.end(),
			                              [this](const auto& ec) { return ec->mKey == this->mMustBePresentUuid; });
			BC_ASSERT_TRUE(isPresent);
			if (!isPresent) {
				string actualUuid{};
				for (auto const& i : extendedContactList) {
					actualUuid.append(i->mKey).append(";");
				}
				SLOGD << "Must be present UUID is : " << mMustBePresentUuid << " but only [" << actualUuid
				      << "] were present.";
			}
		}
	}
	void onError(const SipStatus&) override {
		BC_FAIL("Only onRecordFound must be called.");
	}
	void onInvalid(const SipStatus&) override {
		BC_FAIL("Only onRecordFound must be called.");
	}
	void onContactUpdated(const shared_ptr<ExtendedContact>&) override {
		BC_FAIL("Only onRecordFound must be called.");
	}

private:
	int mExpectedNumberOfContact = 0;
	string mMustBePresentUuid{};
};

/**
 * Insert a contact into the registrarDB.
 */
void insertUserContact(Agent& agent, const SipUri& user, const sip_contact_t* contact) {
	BindingParameters parameter{};
	parameter.globalExpire = chrono::seconds{1000};
	parameter.callId = "random_id_necessary_to_bind_" + to_string(notSoRandomId++);
	parameter.withGruu = true;

	agent.getRegistrarDb().bind(user, contact, parameter, make_shared<RegisterBindListener>(user.str()));
	expectedDoneBindings++;

	CoreAssert{agent}.wait([]() { return LOOP_ASSERTION(doneBindings == expectedDoneBindings); }).hard_assert_passed();
}

void insertContact(Agent& agent, const string& sipUri, const string& paramList) {
	Home home{};
	SipUri user{sipUri + ";" + paramList};
	auto contact = sip_contact_create(home.home(), (url_string_t*)user.str().c_str(), nullptr);
	insertUserContact(agent, user, contact);
}

/**
 * Send REGISTER requests
 */
void sendRegisterRequest(const Server& proxy, const string& sipUri, const string& paramList, const string& uuid) {

	belle_sip::Agent belleSipUtils{
	    "0.0.0.0",
	    BELLE_SIP_LISTENING_POINT_RANDOM_PORT,
	    "TCP",
	    [](int status) {
		    if (status != 100) {
			    BC_ASSERT_CPP_EQUAL(status, 200);
			    responseReceived++;
		    }
	    },
	    nullptr,
	};

	stringstream request{};
	request << "REGISTER sip:127.0.0.1:" << proxy.getFirstPort() << ";transport=tcp SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 10.10.10.10:5060;branch=z9hG4bK1439638806\r\n"
	        << "From: <" << sipUri << ">;tag=465687829\r\n"
	        << "To: <" << sipUri << ">\r\n"
	        << "Call-ID: call-id-" << notSoRandomId++ << "\r\n"
	        << "CSeq: 20 REGISTER\r\n"
	        << "Contact: <" << sipUri << ";" << paramList << ">;+sip.instance=" << uuid << "\r\n"
	        << "Max-Forwards: 70\r\n"
	        << "Expires: 3600\r\n"
	        << "User-Agent: BelleSipUtils\r\n"
	        << "Content-Length: 0\r\n\r\n";
	belleSipUtils.sendRawRequest(request.str());

	// Flexisip and belle-sip loop, until response is received by the belle-sip stack.
	// If after 5s nothing is received we break the loop and the test should fail.
	expectedResponseReceived++;

	CoreAssert{proxy, belleSipUtils}
	    .wait([]() { return LOOP_ASSERTION(responseReceived == expectedResponseReceived); })
	    .hard_assert_passed();
}

void checkResultInDb(Agent& agent,
                     const SipUri& uri,
                     const shared_ptr<RegisterFetchListener>& fetchListener,
                     bool recursive = true) {
	agent.getRegistrarDb().fetch(uri, fetchListener, recursive);
	expectedFetchingDone++;
	CoreAssert{agent}.wait([]() { return LOOP_ASSERTION(fetchingDone == expectedFetchingDone); }).hard_assert_passed();
}

void startTest(Server& proxy) {
	// Starting Flexisip
	proxy.start();
	auto& agent = *proxy.getAgent();

	// FCM
	insertContact(agent, "sip:fcm1@sip.example.org", "pn-provider=fcm;pn-prid=aFcmToken;pn-param=aProjectId");
	insertContact(agent, "sip:fcm2@sip.example.org",
	              "pn-provider=fcm;pn-prid=aUniqueFcmToken;pn-param=aUniqueProjectId");
	insertContact(agent, "sip:fcm3@sip.example.org", "pn-provider=fcm;pn-prid=aUniqueFcmToken;pn-param=aProjectId");
	insertContact(agent, "sip:fcm4@sip.example.org", "pn-provider=fcm;pn-prid=aFcmToken;pn-param=aUniqueProjectId");

	// APNS (simple ones)
	insertContact(agent, "sip:apns1@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken;pn-param=aProjectId.aBundleId");
	insertContact(agent, "sip:apns2@sip.example.org",
	              "pn-provider=apns.dev;pn-prid=aUniqueRemoteToken;pn-param=aProjectId.aBundleId");
	insertContact(agent, "sip:apns3@sip.example.org",
	              "pn-provider=apns;pn-prid=aPushKitToken;pn-param=aUniqueProjectId.aBundleId.voip");

	// APNS (with 2 tokens)
	insertContact(agent, "sip:apns4@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns5@sip.example.org",
	              "pn-provider=apns;pn-prid=aUniqueRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns6@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aUniquePushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns7@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aUniqueProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns8@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns9@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns10@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns11@sip.example.org",
	              "pn-provider=apns;pn-prid=:remote&:voip;pn-param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns12@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:apns13@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");

	// Multiple entries with same tokens are possible with Redis because no cleaning is done on biding, except
	// if unique key are the same.
	insertContact(agent, "sip:elisa@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:elisa@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");
	insertContact(agent, "sip:elisa@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	              "param=aProjectID.aBundleID.remote&voip");

	// Legacy contact parameters (apple)
	insertContact(agent, "sip:apns14@sip.example.org",
	              "pn-provider=apns;pn-prid=aRemoteToken;pn-param=ABCD1234.aBundleId");
	insertContact(agent, "sip:apns15@sip.example.org",
	              "pn-provider=apns.dev;pn-prid=aRemoteToken;pn-param=ABCD1234.aBundleId");
	insertContact(agent, "sip:apns16@sip.example.org",
	              "pn-provider=apns;pn-prid=aUniqueRemoteToken;pn-param=ABCD1234.aBundleId");

	// Legacy contact parameters (firebase)
	insertContact(agent, "sip:fcm5@sip.example.org", "pn-provider=fcm;pn-prid=aToken;pn-param=aProjectId");
	insertContact(agent, "sip:fcm6@sip.example.org", "pn-provider=fcm;pn-prid=aUniqueToken;pn-param=aProjectId");

	// All "sleep" calls are here to make "updatedTime" different for all entries.
	sleep(1);

	// FCM
	sendRegisterRequest(proxy, "sip:fcm1@sip.example.org", "pn-provider=fcm;pn-prid=aFcmToken;pn-param=aProjectId",
	                    "fcm1Reg");
	sendRegisterRequest(proxy, "sip:fcm2@sip.example.org",
	                    "pn-provider=fcm;pn-prid=aOtherUniqueFcmToken;pn-param=aOtherUniqueProjectId", "fcm2Reg");
	sendRegisterRequest(proxy, "sip:fcm3@sip.example.org",
	                    "pn-provider=fcm;pn-prid=aOtherUniqueFcmToken;pn-param=aProjectId", "fcm3Reg");
	sendRegisterRequest(proxy, "sip:fcm4@sip.example.org",
	                    "pn-provider=fcm;pn-prid=aFcmToken;pn-param=aOtherUniqueProjectId", "fcm4Reg");

	// APNS (simple ones)
	sendRegisterRequest(proxy, "sip:apns1@sip.example.org",
	                    "pn-provider=apns;pn-prid=aRemoteToken;pn-param=aProjectId.aBundleId", "apns1Reg");
	sendRegisterRequest(proxy, "sip:apns2@sip.example.org",
	                    "pn-provider=apns.dev;pn-prid=aOtherUniqueRemoteToken;pn-param=aProjectId.aBundleId",
	                    "apns2Reg");
	sendRegisterRequest(proxy, "sip:apns3@sip.example.org",
	                    "pn-provider=apns;pn-prid=aPushKitToken;pn-param=aOtherUniqueProjectId.aBundleId.voip",
	                    "apns3Reg");

	// APNS (with 2 tokens)
	sendRegisterRequest(proxy, "sip:apns4@sip.example.org",
	                    "pn-provider=apns;pn-prid=RemoteToken:remote&aPushKitToken:"
	                    "voip;pn-param=aProjectID.aBundleID.voip&remote",
	                    "apns4Reg");
	sendRegisterRequest(proxy, "sip:apns5@sip.example.org",
	                    "pn-provider=apns;pn-prid=aOtherUniqueRemoteToken:remote&aPushKitToken:"
	                    "voip;pn-param=aProjectID.aBundleID.remote&voip",
	                    "apns5Reg");
	sendRegisterRequest(proxy, "sip:apns6@sip.example.org",
	                    "pn-provider=apns;pn-prid=aRemoteToken:remote&aOtherUniquePushKitToken:"
	                    "voip;pn-param=aProjectID.aBundleID.remote&voip",
	                    "apns6Reg");
	sendRegisterRequest(proxy, "sip:apns7@sip.example.org",
	                    "pn-provider=apns;pn-prid=aPushKitToken:voip&aRemoteToken:remote;pn-param="
	                    "aOtherUniqueProjectID.aBundleID.remote&voip",
	                    "apns7Reg");
	sendRegisterRequest(proxy, "sip:apns8@sip.example.org",
	                    "pn-provider=apns;pn-prid=aRemoteToken:CrashTest&aPushKitToken-butnotwellformated;pn-param="
	                    "aBadFormattedProjectID-aBundleID-remote-voip",
	                    "apns8Reg");
	sendRegisterRequest(proxy, "sip:apns9@sip.example.org",
	                    "pn-provider=apns;pn-prid=RemoteToken:remote-aPushKitToken:"
	                    "voip;pn-param=aProjectID.aBundleID.remote&voip",
	                    "apns9Reg");
	sendRegisterRequest(proxy, "sip:apns10@sip.example.org",
	                    "pn-provider=apns;pn-prid=&blablabla:remote;pn-param=aProjectID.aBundleID.remote&voip",
	                    "apns10Reg");
	sendRegisterRequest(proxy, "sip:apns11@sip.example.org",
	                    "pn-provider=apns;pn-prid=:remote&:voip;pn-param=aProjectID.aBundleID.remote&voip",
	                    "apns11Reg");
	sendRegisterRequest(proxy, "sip:apns12@sip.example.org",
	                    "pn-provider=apns;pn-prid=RemoteToken:remote&aPushKitToken:"
	                    "voip;pn-param=aProjectID.aBundleID_remote&voip",
	                    "apns12Reg");
	sendRegisterRequest(proxy, "sip:apns13@sip.example.org",
	                    "pn-provider=apns;pn-prid=RemoteToken:remote&aPushKitToken:"
	                    "voip;pn-param=aProjectID_aBundleID_remote&voip",
	                    "apns13Reg");

	// Multiple entries with same tokens
	sendRegisterRequest(proxy, "sip:elisa@sip.example.org",
	                    "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	                    "param=aProjectID.aBundleID.remote&voip",
	                    "elisa1");
	sleep(1);
	sendRegisterRequest(proxy, "sip:elisa@sip.example.org",
	                    "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	                    "param=aProjectID.aBundleID.remote&voip",
	                    "elisa10");
	sleep(1);
	sendRegisterRequest(proxy, "sip:elisa@sip.example.org",
	                    "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	                    "param=aProjectID.aBundleID.remote&voip",
	                    "elisa20");
	sleep(1);
	sendRegisterRequest(proxy, "sip:elisa@sip.example.org",
	                    "pn-provider=apns;pn-prid=aRemoteToken:remote&aPushKitToken:voip;pn-"
	                    "param=aProjectID.aBundleID.remote&voip",
	                    "elisa15");

	// Legacy contact parameters (apple)
	sendRegisterRequest(proxy, "sip:apns14@sip.example.org", "pn-type=apple;pn-tok=aRemoteToken;app-id=aBundleId.prod",
	                    "apns14Reg");
	sendRegisterRequest(proxy, "sip:apns15@sip.example.org", "pn-type=apple;pn-tok=aRemoteToken;app-id=aBundleId.dev",
	                    "apns15Reg");
	sendRegisterRequest(proxy, "sip:apns16@sip.example.org",
	                    "pn-type=apple;pn-tok=aOtherUniqueRemoteToken;app-id=aBundleId.prod", "apns16Reg");

	// Legacy contact parameters (firebase)
	sendRegisterRequest(proxy, "sip:fcm5@sip.example.org", "pn-type=google;pn-tok=aToken;app-id=aProjectId", "fcm5Reg");
	sendRegisterRequest(proxy, "sip:fcm6@sip.example.org",
	                    "pn-type=firebase;pn-tok=aOtherUniqueToken;app-id=aProjectId", "fcm6Reg");

	// FCM
	// Same prid and param --> replaced
	checkResultInDb(agent, SipUri{"sip:fcm1@sip.example.org"}, make_shared<RegisterFetchListener>(1, "fcm1Reg"));
	// Different prid and param --> both kept
	checkResultInDb(agent, SipUri{"sip:fcm2@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Different prid but same param --> both kept
	checkResultInDb(agent, SipUri{"sip:fcm3@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Same prid but different param --> both kept
	checkResultInDb(agent, SipUri{"sip:fcm4@sip.example.org"}, make_shared<RegisterFetchListener>(2));

	// APNS (simple ones)
	// Same prid and param --> replaced
	checkResultInDb(agent, SipUri{"sip:apns1@sip.example.org"}, make_shared<RegisterFetchListener>(1, "apns1Reg"));
	// Different prid but same param --> both kept
	checkResultInDb(agent, SipUri{"sip:apns2@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Same prid but different param --> both kept
	checkResultInDb(agent, SipUri{"sip:apns3@sip.example.org"}, make_shared<RegisterFetchListener>(2));

	// APNS (with 2 tokens)
	// All same (only param suffix is reversed) --> replaced
	checkResultInDb(agent, SipUri{"sip:apns4@sip.example.org"}, make_shared<RegisterFetchListener>(1, "apns4Reg"));
	// Same PushKitToken, different RemoteToken, same param --> replaced
	checkResultInDb(agent, SipUri{"sip:apns5@sip.example.org"}, make_shared<RegisterFetchListener>(1, "apns5Reg"));
	// Different PushKitToken, same RemoteToken, same param --> replaced
	checkResultInDb(agent, SipUri{"sip:apns6@sip.example.org"}, make_shared<RegisterFetchListener>(1, "apns6Reg"));
	// Same PushKitToken, same RemoteToken, Different param --> both kept
	checkResultInDb(agent, SipUri{"sip:apns7@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Badly formated register, can't really compare --> both kept
	checkResultInDb(agent, SipUri{"sip:apns8@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Invalid prid ('&' not present), can't really compare --> both kept
	checkResultInDb(agent, SipUri{"sip:apns9@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Invalid prid (only remote present), can't really compare --> both kept
	checkResultInDb(agent, SipUri{"sip:apns10@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Invalid prid (only suffix for remote and voip), can't really compare --> both kept
	checkResultInDb(agent, SipUri{"sip:apns11@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Invalid pn-param ('_' before instead of '.'), can't really compare --> both kept
	checkResultInDb(agent, SipUri{"sip:apns12@sip.example.org"}, make_shared<RegisterFetchListener>(2));
	// Invalid pn-param (no '.'), can't really compare --> both kept
	checkResultInDb(agent, SipUri{"sip:apns13@sip.example.org"}, make_shared<RegisterFetchListener>(2));

	// Multiples ones, all with the same tokens, only the last inserted must remain (cleaning done at biding
	// with internalDB, at fetching with Redis)
	checkResultInDb(agent, SipUri{"sip:elisa@sip.example.org"}, make_shared<RegisterFetchListener>(1, "elisa15"));

	// Legacy contact parameters (apple)
	// Same prid and param --> replaced
	checkResultInDb(agent, SipUri{"sip:apns14@sip.example.org"}, make_shared<RegisterFetchListener>(1, "apns14Reg"));
	// Same prid and param --> replaced
	checkResultInDb(agent, SipUri{"sip:apns15@sip.example.org"}, make_shared<RegisterFetchListener>(1, "apns15Reg"));
	// Different prid but same param --> both kept
	checkResultInDb(agent, SipUri{"sip:apns16@sip.example.org"}, make_shared<RegisterFetchListener>(2));

	// Legacy contact parameters (firebase)
	// Same prid and param --> replaced
	checkResultInDb(agent, SipUri{"sip:fcm5@sip.example.org"}, make_shared<RegisterFetchListener>(1, "fcm5Reg"));
	// Different prid but same param --> both kept
	checkResultInDb(agent, SipUri{"sip:fcm6@sip.example.org"}, make_shared<RegisterFetchListener>(2));
}

void duplicatePushTokenRegisterInternalDbTest() {
	Server proxy{};
	startTest(proxy);
}

void duplicatePushTokenRegisterRedisTest() {
	RedisServer redis{};
	Server proxy({
	    {"global/aliases", "127.0.0.1"},
	    {"module::Registrar/reg-domains", "sip.example.org"},
	    {"module::Registrar/db-implementation", "redis"},
	    {"module::Registrar/redis-server-domain", "localhost"},
	    {"module::Registrar/redis-server-port", to_string(redis.port())},
	    {"module::DoSProtection/enabled", "false"},
	});
	startTest(proxy);
}

// Check that a REGISTER request with an invalid contact added after a valid contact is detected and leads to a 400 -
// Bad request reply
void invalidContactInRequest() {
	RedisServer redis{};
	Server proxyServer({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"global/aliases", "127.0.0.1"},
	    {"module::Registrar/reg-domains", "sip.example.org"},
	    {"module::Registrar/max-contacts-per-registration", "2"},
	    {"module::Registrar/db-implementation", "redis"},
	    {"module::Registrar/redis-server-domain", "localhost"},
	    {"module::Registrar/redis-server-port", to_string(redis.port())},
	    {"module::DoSProtection/enabled", "false"},
	});
	proxyServer.start();

	const string sipUri("sip:user@sip.example.org");
	const string uuid("fcm1Reg");

	stringstream badRequest{};
	badRequest << "REGISTER " << sipUri << " SIP/2.0\r\n"
	           << "From: <" << sipUri << ">;tag=465687829\r\n"
	           << "To: <" << sipUri << ">\r\n"
	           << "Call-ID: stub-call-id\r\n"
	           << "CSeq: 20 REGISTER\r\n"
	           << "Contact: <" << sipUri << ">;+sip.instance=" << uuid << "\r\n"
	           << "Contact: badContact\r\n"
	           << "Expires: 3600\r\n"
	           << "Content-Length: 0\r\n\r\n";

	NtaAgent client{proxyServer.getRoot(), "sip:127.0.0.1:0"};
	auto transaction =
	    client.createOutgoingTransaction(badRequest.str(), "sip:127.0.0.1:"s + proxyServer.getFirstPort());

	CoreAssert{proxyServer}
	    .wait([&transaction]() { return LOOP_ASSERTION(transaction->isCompleted()); })
	    .assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 400);
}

// Check that the presence of an invalid contact in the database does not invalidate a valid REGISTER request of this
// user
void invalidContactInDb() {
	RedisServer redis{};
	Server proxyServer({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"global/aliases", "127.0.0.1"},
	    {"module::Registrar/reg-domains", "sip.example.org"},
	    {"module::Registrar/db-implementation", "redis"},
	    {"module::Registrar/redis-server-domain", "localhost"},
	    {"module::Registrar/redis-server-port", to_string(redis.port())},
	    {"module::DoSProtection/enabled", "false"},
	});
	proxyServer.start();

	const string sipUri("sip:user@sip.example.org");
	const string uuid("fcm1Reg");
	const SipUri userUri(sipUri);

	// fill the database with a valid and an invalid contact
	{
		Home home{};
		auto createContact = [&](const char* url) {
			return sip_contact_create(home.home(), (url_string_t*)(url), nullptr);
		};
		auto contact = createContact("sip:validContact@sip.example.org");
		contact->m_next = createContact("sop:invalidContact@sip.example.com");
		insertUserContact(*proxyServer.getAgent(), userUri, contact);
	}

	// send a valid REGISTER request
	stringstream validRequest{};
	validRequest << "REGISTER " << sipUri << " SIP/2.0\r\n"
	             << "From: <" << sipUri << ">;tag=465687829\r\n"
	             << "To: <" << sipUri << ">\r\n"
	             << "Call-ID: stub-call-id\r\n"
	             << "CSeq: 20 REGISTER\r\n"
	             << "Contact: <" << sipUri << ">;+sip.instance=" << uuid << "\r\n"
	             << "Expires: 3600\r\n"
	             << "Content-Length: 0\r\n\r\n";

	NtaAgent client{proxyServer.getRoot(), "sip:127.0.0.1:0"};
	auto transaction =
	    client.createOutgoingTransaction(validRequest.str(), "sip:127.0.0.1:"s + proxyServer.getFirstPort());

	CoreAssert{proxyServer}
	    .wait([&transaction]() { return LOOP_ASSERTION(transaction->isCompleted()); })
	    .assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);

	auto const expectedContact{2};
	checkResultInDb(*proxyServer.getAgent(), userUri, make_shared<RegisterFetchListener>(expectedContact, uuid));
}

// Check that the registrar min-expires parameter is taken into account in the server response
void minExpires() {
	const auto minExpires = 900;
	Server proxyServer({
	    {"module::Registrar/reg-domains", "sip.example.org"},
	    {"module::Registrar/min-expires", to_string(minExpires)},
	    {"module::DoSProtection/enabled", "false"},
	});
	proxyServer.start();

	const string sipUri("sip:user@sip.example.org");

	// send a valid REGISTER request with an expire smaller than min-expires
	stringstream validRequest{};
	validRequest << "REGISTER " << sipUri << " SIP/2.0\r\n"
	             << "From: <" << sipUri << ">;tag=465687829\r\n"
	             << "To: <" << sipUri << ">\r\n"
	             << "Call-ID: stub-call-id\r\n"
	             << "CSeq: 20 REGISTER\r\n"
	             << "Contact: <" << sipUri << ">\r\n"
	             << "Expires: 600\r\n"
	             << "Content-Length: 0\r\n\r\n";

	NtaAgent client{proxyServer.getRoot(), "sip:127.0.0.1:0"};
	auto transaction =
	    client.createOutgoingTransaction(validRequest.str(), "sip:127.0.0.1:"s + proxyServer.getFirstPort());

	CoreAssert{proxyServer}.wait([&transaction] { return transaction->isCompleted(); }).assert_passed();

	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);
	auto response = transaction->getResponse();
	BC_HARD_ASSERT(response != nullptr);

	const auto rawResponse = response->msgAsString();
	SLOGD << "Server response:\n" << rawResponse;
	const auto* sipMsg = response->getSip();
	BC_HARD_ASSERT(sipMsg != nullptr);
	const auto* expire = sipMsg->sip_expires;
	BC_HARD_ASSERT(expire != nullptr);
	BC_ASSERT_CPP_EQUAL(expire->ex_delta, minExpires);
}

/*
 * When a REGISTER request goes through the RegistrarModule with more than "max-contacts-per-registration" contact
 * headers, test that it is rejected with a 403 response from the proxy.
 */
void registerUserWithTooManyContactHeaders() {
	Server proxy{{
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/max-contacts-per-registration", "1"},
	    {"module::Registrar/reg-domains", "localhost"},
	}};
	proxy.start();
	static const string clientSipIdentity = "sip:user@localhost";
	static const string proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();

	// Create a REGISTER request with 2 "Contact:" headers
	auto request = make_unique<MsgSip>();
	request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
	request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
	request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
	request->makeAndInsert<SipHeaderCallID>("stub-call-id");
	request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_register);
	request->makeAndInsert<SipHeaderContact>("<" + clientSipIdentity + ":1324;transport=tcp>");
	request->makeAndInsert<SipHeaderContact>("<" + clientSipIdentity + ":1324;transport=tcp>");
	request->makeAndInsert<SipHeaderExpires>(10);

	// Instantiate the client and send the request through an outgoing transaction
	auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:0"};
	auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

	CoreAssert{proxy}.wait([&transaction]() { return transaction->isCompleted(); }).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 403);
}

/*
 * With the default proxy configuration, a UAC should be able to delete an existing binding (with expire=0) while also
 * setting a new contact in the same REGISTER
 */
void clientCanDeleteExistingBindingWhenRegistering() {
	auto proxy = Server({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/reg-domains", "localhost"},
	    {"module::Registrar/db-implementation", "internal"},
	});
	proxy.start();
	auto asserter = CoreAssert(proxy);
	const auto& clientSipIdentity = "sip:user@localhost"s;
	const auto& proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();
	constexpr auto& existingContact = "sip:127.0.0.1:666;transport=tcp";
	auto& regDb = proxy.getAgent()->getRegistrarDb();
	ContactInserter(regDb).setAor(clientSipIdentity).setExpire(10s).insert({existingContact});
	const auto& records = dynamic_cast<const RegistrarDbInternal&>(regDb.getRegistrarBackend()).getAllRecords();
	BC_HARD_ASSERT_CPP_EQUAL(records.size(), 1);

	// Create a REGISTER request that deletes the existing binding and inserts a new one
	auto request = make_unique<MsgSip>();
	request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
	request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
	request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
	request->makeAndInsert<SipHeaderCallID>("stub-call-id");
	request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_register);
	request->makeAndInsert<SipHeaderContact>("<"s + existingContact + ">;expires=0");
	request->makeAndInsert<SipHeaderContact>("<" + clientSipIdentity + ":1324;transport=tcp>");
	request->makeAndInsert<SipHeaderExpires>(10);

	// Instantiate the client and send the request through an outgoing transaction
	auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:0"};
	auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

	asserter.wait([&transaction]() { return transaction->isCompleted(); }).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);

	BC_HARD_ASSERT_CPP_EQUAL(records.size(), 1);
	const auto& contacts = records.begin()->second->getExtendedContacts();
	BC_HARD_ASSERT_CPP_EQUAL(contacts.size(), 1);
	BC_ASSERT(contacts.latest()->get()->urlAsString() != existingContact);
}

/*
 * Test the processing of REGISTER requests with several contact entries.
 * Verify that expiry values are correctly set.
 */
void registerSeveralContactsAtOnce() {
	auto proxy = Server({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/reg-domains", "localhost"},
	    {"module::Registrar/db-implementation", "internal"},
	});
	proxy.start();
	auto asserter = CoreAssert(proxy);
	const auto clientSipIdentity = "sip:user@localhost"s;
	const auto proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();
	const auto contact1 = clientSipIdentity + ":1234";
	const auto expiryContact1 = 100;
	const auto contact2 = clientSipIdentity + ":5678";
	const auto expiryContact2 = 200;
	const auto contact3 = clientSipIdentity + ":9123";
	const auto expiryContact3 = 300;

	auto request = make_unique<MsgSip>();
	request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
	request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
	request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
	request->makeAndInsert<SipHeaderCallID>("stub-call-id");
	request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_register);
	request->makeAndInsert<SipHeaderExpires>(expiryContact1);
	request->makeAndInsert<SipHeaderContact>("<" + contact1 + ";transport=tcp>");
	request->makeAndInsert<SipHeaderContact>("<" + contact2 + ";transport=tcp>;expires=" + to_string(expiryContact2));
	request->makeAndInsert<SipHeaderContact>("<" + contact3 + ";transport=tcp>;expires=" + to_string(expiryContact3));

	auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:0"};
	const auto clientSipUri = "sip:user@127.0.0.1:"s + client.getFirstPort();
	auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

	asserter.wait([&transaction]() { return transaction->isCompleted(); }).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);

	const auto& regDb = proxy.getAgent()->getRegistrarDb();
	const auto& records = dynamic_cast<const RegistrarDbInternal&>(regDb.getRegistrarBackend()).getAllRecords();

	BC_ASSERT_CPP_EQUAL(records.size(), 1);
	const auto& contacts = records.begin()->second->getExtendedContacts();
	BC_ASSERT_CPP_EQUAL(contacts.size(), 3);
	const auto contact1InDb = contacts.begin()->get();
	BC_ASSERT(string_utils::startsWith(contact1InDb->urlAsString(), contact1));
	BC_ASSERT_CPP_EQUAL(contact1InDb->getSipExpires().count(), expiryContact1);
	const auto contact2InDb = (++contacts.begin())->get();
	BC_ASSERT(string_utils::startsWith(contact2InDb->urlAsString(), contact2));
	BC_ASSERT_CPP_EQUAL(contact2InDb->getSipExpires().count(), expiryContact2);
	const auto contact3InDb = (++ ++contacts.begin())->get();
	BC_ASSERT(string_utils::startsWith(contact3InDb->urlAsString(), contact3));
	BC_ASSERT_CPP_EQUAL(contact3InDb->getSipExpires().count(), expiryContact3);
}

/*
 * Test the usage of the wildcard '*' 'Contact' header field in case no 'Expires' header field is present in the
 * request.
 *
 *  RFC3261 10.2.2
 *  The REGISTER-specific Contact header field value of "*" applies to
 *  all registrations, but it MUST NOT be used unless the Expires header
 *  field is present with a value of "0".
 */
void missingExpiresHeaderWithWildcardContactHeader() {
	auto proxy = Server({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/reg-domains", "localhost"},
	    {"module::Registrar/db-implementation", "internal"},
	});
	proxy.start();
	auto asserter = CoreAssert(proxy);
	const auto clientSipIdentity = "sip:user@localhost"s;
	const auto proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();

	auto& regDb = proxy.getAgent()->getRegistrarDb();
	ContactInserter(regDb)
	    .setAor(clientSipIdentity)
	    .setExpire(10s)
	    .insert({"sip:127.0.0.1:1234;transport=tcp"})
	    .insert({"sip:127.0.0.1:5678;transport=tcp"});
	const auto& records = dynamic_cast<const RegistrarDbInternal&>(regDb.getRegistrarBackend()).getAllRecords();
	BC_HARD_ASSERT_CPP_EQUAL(records.size(), 1);

	auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:0"};
	const auto clientSipUri = "sip:user@127.0.0.1:"s + client.getFirstPort();

	// Invalid usage: missing 'Expires' header.
	auto request = make_unique<MsgSip>();
	request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
	request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
	request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
	request->makeAndInsert<SipHeaderCallID>("stub-call-id");
	request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_register);
	request->makeAndInsert<SipHeaderContact>("*");

	auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

	asserter.wait([&transaction]() { return transaction->isCompleted(); }).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 400);

	BC_ASSERT_CPP_EQUAL(records.size(), 1);
	const auto& contacts = records.begin()->second->getExtendedContacts();
	BC_ASSERT_CPP_EQUAL(contacts.size(), 2);
}

/**
 * Test the usage of the wildcard '*' 'Contact' header field in case no previous binding exists.
 */
void wildcardContactHeaderWithoutBinding() {
	RedisServer redis{};

	auto proxy = Server({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/reg-domains", "localhost"},
	    {"module::Registrar/db-implementation", "redis"},
	    {"module::Registrar/redis-server-domain", "localhost"},
	    {"module::Registrar/redis-server-port", to_string(redis.port())},
	    {"module::DoSProtection/enabled", "false"},
	});
	proxy.start();
	auto asserter = CoreAssert(proxy);
	const auto& clientSipIdentity = "sip:user@localhost"s;
	const auto& proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();

	// Create a REGISTER request that deletes the existing bindings
	auto request = make_unique<MsgSip>();
	request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
	request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
	request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
	request->makeAndInsert<SipHeaderCallID>("stub-call-id");
	request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_register);
	request->makeAndInsert<SipHeaderContact>("<*>");
	request->makeAndInsert<SipHeaderExpires>(0);

	// Instantiate the client and send the request through an outgoing transaction
	auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:0"};
	auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

	asserter.wait([&transaction]() { return transaction->isCompleted(); }).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);
}

/*
 * Test correct usage of the wildcard '*' 'Contact' header field.
 *
 *  RFC3261 10.2.2
 *  The REGISTER-specific Contact header field value of "*" applies to
 *  all registrations, but it MUST NOT be used unless the Expires header
 *  field is present with a value of "0".
 */
void correctWildcardContactHeaderUsage() {
	auto proxy = Server({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/reg-domains", "localhost"},
	    {"module::Registrar/db-implementation", "internal"},
	});
	proxy.start();
	auto asserter = CoreAssert(proxy);
	const auto clientSipIdentity = "sip:user@localhost"s;
	const auto proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();

	auto& regDb = proxy.getAgent()->getRegistrarDb();
	ContactInserter(regDb)
	    .setAor(clientSipIdentity)
	    .setExpire(10s)
	    .insert({"sip:127.0.0.1:1234;transport=tcp"})
	    .insert({"sip:127.0.0.1:5678;transport=tcp"});
	const auto& records = dynamic_cast<const RegistrarDbInternal&>(regDb.getRegistrarBackend()).getAllRecords();
	BC_HARD_ASSERT_CPP_EQUAL(records.size(), 1);

	auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:0"};
	const auto clientSipUri = "sip:user@127.0.0.1:"s + client.getFirstPort();

	// Invalid usage: 'Contact' header field does not only contain '*'.
	auto request = make_unique<MsgSip>();
	request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
	request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
	request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
	request->makeAndInsert<SipHeaderCallID>("stub-call-id");
	request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_register);
	request->makeAndInsert<SipHeaderExpires>(0);
	request->makeAndInsert<SipHeaderContact>("*");

	auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

	asserter.wait([&transaction]() { return transaction->isCompleted(); }).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);

	BC_ASSERT_CPP_EQUAL(records.size(), 0);
}

/*
 * Test the processing of REGISTER requests when no expiry value is provided.
 *
 * RFC3261 10.2.1.1
 * If neither mechanism for expressing a suggested expiration time is
 * present in a REGISTER, the client is indicating its desire for the
 * server to choose.
 */
void registerWithoutExpiryValueInRequest() {
	const auto defaultExpires = 20min;
	auto proxy = Server({
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/default-expires", to_string(defaultExpires.count()) + "min"},
	    {"module::Registrar/reg-domains", "localhost"},
	    {"module::Registrar/db-implementation", "internal"},
	});
	proxy.start();
	auto asserter = CoreAssert(proxy);
	const auto clientSipIdentity = "sip:user@localhost"s;
	const auto proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();
	auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:0"};
	const auto clientSipUri = "sip:user@127.0.0.1:"s + client.getFirstPort();

	auto request = make_unique<MsgSip>();
	request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
	request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
	request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
	request->makeAndInsert<SipHeaderCallID>("stub-call-id");
	request->makeAndInsert<SipHeaderCSeq>(20u, sip_method_register);
	request->makeAndInsert<SipHeaderContact>("<" + clientSipUri + ";transport=tcp>");

	auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

	asserter.wait([&transaction]() { return transaction->isCompleted(); }).assert_passed();
	BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);

	const auto& regDb = proxy.getAgent()->getRegistrarDb();
	const auto& records = dynamic_cast<const RegistrarDbInternal&>(regDb.getRegistrarBackend()).getAllRecords();

	BC_ASSERT_CPP_EQUAL(records.size(), 1);
	const auto& contacts = records.begin()->second->getExtendedContacts();
	BC_ASSERT_CPP_EQUAL(contacts.size(), 1);
	const auto contact = contacts.begin()->get();
	BC_ASSERT(string_utils::startsWith(contact->urlAsString(), clientSipUri));
	BC_ASSERT(contact->getSipExpires() == defaultExpires);
}

/**
 * When a client (which does not provide a "+sip.instance") registers several times with the exact same information
 * (especially: same host:port in the contact header field), test the first registration gets updated once later
 * registrations are processed.
 *
 * Here we test the worst case scenario: when a client registers with the same host:port but through two distinct
 * tport_t instances. We trigger this behavior by restarting the proxy between the two registration attempts.
 */
void uniqueEntryForSubsequentExactSameRegistrationsWithoutSipInstance() {
	int id{};
	string port{"0"};
	string clientSipUri{};
	bool contactRegistered{};
	const string clientSipIdentity{"sip:user@localhost"};
	const Record::Key recordKey{SipUri{clientSipIdentity}, false};

	RedisServer redis{};
	const map<string, string> config = {{
	    {"global/transports", "sip:127.0.0.1:0"},
	    {"module::Registrar/enabled", "true"},
	    {"module::Registrar/reg-domains", "localhost"},
	    {"module::Registrar/db-implementation", "redis"},
	    {"module::Registrar/redis-server-domain", "localhost"},
	    {"module::Registrar/redis-server-port", to_string(redis.port())},
	    {"module::Registrar/redis-slave-check-period", "1s"},
	}};

	const auto test = [&](Server& proxy) {
		CoreAssert asserter{proxy};
		const auto proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort();

		auto client = NtaAgent{proxy.getRoot(), "sip:127.0.0.1:" + port};
		clientSipUri = "sip:user@127.0.0.1:"s + client.getFirstPort();
		auto request = make_unique<MsgSip>();
		request->makeAndInsert<SipHeaderRequest>(sip_method_register, "sip:localhost");
		request->makeAndInsert<SipHeaderFrom>(clientSipIdentity, "stub-from-tag");
		request->makeAndInsert<SipHeaderTo>(clientSipIdentity);
		request->makeAndInsert<SipHeaderCallID>("stub-call-id");
		request->makeAndInsert<SipHeaderCSeq>(20u + ++id, sip_method_register);
		request->makeAndInsert<SipHeaderContact>("<" + clientSipUri + ";transport=tcp>");

		auto transaction = client.createOutgoingTransaction(std::move(request), proxyUri);

		asserter.wait([&transaction] { return transaction->isCompleted(); }).hard_assert_passed();
		port = client.getFirstPort(); // Reuse the port from the first client for further registration attempts.
		asserter.wait([&] { return LOOP_ASSERTION(contactRegistered); }).hard_assert_passed();
	};

	const auto dbListener = make_shared<ContactRegisteredCallback>(
	    [&clientSipUri, &contactRegistered](const shared_ptr<Record>& record, const string&) {
		    BC_HARD_ASSERT(record != nullptr);
		    const auto contacts = record->getExtendedContacts();
		    BC_HARD_ASSERT(contacts.size() == 1);
		    const auto contact = (*contacts.latest())->toSipUriClean().str();
		    BC_ASSERT_CPP_EQUAL(contact, clientSipUri);

		    contactRegistered = true;
	    });

	// Send the first REGISTER request and stop the proxy, so the client will be able to register again using the
	// same host:port but through a different tport_t instance (see test description).
	{
		Server proxy{config};
		proxy.start();
		proxy.getRegistrarDb()->subscribe(recordKey, dbListener);
		test(proxy);
		contactRegistered = false;
	}

	// Send a second REGISTER request and make sure the existing entry gets updated.
	Server proxy{config};
	proxy.start();
	proxy.getRegistrarDb()->subscribe(recordKey, dbListener);
	test(proxy);
}

/*
 * Verify that when a client (Callee) disconnects abruptly and another client (UnexpectedCallee) reuses the same TCP
 * source port, an INVITE addressed to Callee is NOT delivered to UnexpectedCallee.
 */
void portHijackingProtection() {
	class Client {
	public:
		using OnResponse = function<void(int)>;

		explicit Client(const string& username, const optional<OnResponse>& onResponse = nullopt)
		    : mUsername(username), mOnResponse(onResponse) {
			mClient = make_unique<belle_sip::Agent>(
			    "127.0.0.1", BELLE_SIP_LISTENING_POINT_RANDOM_PORT, "tcp",
			    [this](int status) {
				    if (mRegistered == false && status == 200) {
					    mRegistered = true;
					    return;
				    }
				    if (mOnResponse.has_value()) (*mOnResponse)(status);
			    },
			    [](const belle_sip_request_event_t*) {
				    BC_FAIL("This client received a request, which should not happen in this test");
			    });
		}

		AssertionResult registerToProxy(const string& proxyUri, CoreAssert<>& asserter) const {
			if (!mClient) return ASSERTION_FAILED();
			if (mRegistered) return ASSERTION_PASSED();

			asserter.registerSteppable(*mClient);

			stringstream request{};
			request << "REGISTER sip:sip.test.org SIP/2.0\r\n"
			        << "Via: SIP/2.0/TCP 127.0.0.1:" << mClient->getListeningPort() << ";branch=stub-branch\r\n"
			        << "From: <sip:" << mUsername << "@sip.test.org>;tag=stub-from-tag\r\n"
			        << "To: <sip:" << mUsername << "@sip.test.org>\r\n"
			        << "Call-ID: stub-call-id\r\n"
			        << "CSeq: 20 REGISTER\r\n"
			        << "Contact: <sip:127.0.0.1:" << mClient->getListeningPort() << ";transport=tcp>\r\n"
			        << "Route: <" << proxyUri << ">\r\n"
			        << "Expires: 3600\r\n\r\n";

			mClient->sendRawRequest(request.str());
			return asserter.waitUntil(500ms, [&]() { return LOOP_ASSERTION(mRegistered); });
		}

		string mUsername{};
		optional<OnResponse> mOnResponse{};
		bool mRegistered{};
		unique_ptr<belle_sip::Agent> mClient{};
	};

	Server proxy{{{"global/transports", "sip:127.0.0.1:0;transport=tcp"}}};
	proxy.start();

	const auto proxyUri = "sip:127.0.0.1:"s + proxy.getFirstPort() + ";transport=tcp";

	int portUsedByCallee{};
	int portUsedByUnexpectedCallee{};
	const auto listener = make_shared<ContactRegisteredCallback>([&](const shared_ptr<Record>& record, const string&) {
		if (record == nullptr) return;
		const auto user = record->getAor().getUser();
		if (user != "callee" && user != "unexpected-callee") return;
		const auto contacts = record->getExtendedContacts();
		if (contacts.size() != 1) return;
		const auto contact = (*contacts.latest())->toSipUriClean();
		if (user == "callee") portUsedByCallee = strtol(contact.getPort().data(), nullptr, 10);
		if (user == "unexpected-callee") portUsedByUnexpectedCallee = strtol(contact.getPort().data(), nullptr, 10);
	});
	// Subscribe to registration events, to retrieve the TCP source port used for registrations.
	proxy.getRegistrarDb()->subscribe(Record::Key{SipUri{"sip:callee@sip.test.org"}, false}, listener);
	proxy.getRegistrarDb()->subscribe(Record::Key{SipUri{"sip:unexpected-callee@sip.test.org"}, false}, listener);

	CoreAssert asserter{proxy.getRoot()};

	int inviteAnswerStatus{};
	const Client caller{
	    "caller",
	    [&inviteAnswerStatus](int status) {
		    if (status == 100) return;
		    inviteAnswerStatus = status;
	    },
	};
	caller.registerToProxy(proxyUri, asserter).hard_assert_passed();

	{
		CoreAssert tmpAsserter{proxy.getRoot()};
		const Client callee{"callee"};
		callee.registerToProxy(proxyUri, tmpAsserter).hard_assert_passed();
	} // Leaving this scope simulates an abrupt disconnection of Callee (no UNREGISTER sent to the proxy).

	// Reusing a just-closed TCP source port can fail transiently on Linux (TIME_WAIT window).
	// Iterating once fixes the issue in most cases.
	asserter.iterateAllOnce();

	// However, we still try to register several times as the port may still be already taken.
	unique_ptr<Client> unexpectedCallee{};
	for (auto attempts = 0; attempts < 5; ++attempts) {
		auto candidate = make_unique<Client>("unexpected-callee");
		candidate->mClient->setBindPort(portUsedByCallee);
		CoreAssert attemptAsserter{proxy.getRoot()};
		if (candidate->registerToProxy(proxyUri, attemptAsserter).passed()) {
			unexpectedCallee = std::move(candidate);
			break;
		}
	}

	BC_HARD_ASSERT_NOT_NULL(unexpectedCallee);

	BC_ASSERT_CPP_NOT_EQUAL(portUsedByCallee, 0);
	BC_ASSERT_CPP_EQUAL(portUsedByCallee, portUsedByUnexpectedCallee);

	asserter.registerSteppable(*unexpectedCallee->mClient);

	// A call attempt from Caller to Callee's AOR should NOT be delivered to UnexpectedCallee, even if it reuses the
	// same TCP source port as Callee.
	stringstream request{};
	request << "INVITE sip:callee@sip.test.org SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 127.0.0.1:" << caller.mClient->getListeningPort() << ";branch=stub-branch\r\n"
	        << "From: <sip:caller@sip.test.org>;tag=stub-from-tag\r\n"
	        << "To: <sip:callee@sip.test.org>\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 20 INVITE\r\n"
	        << "Contact: <sip:caller@127.0.0.1:" << caller.mClient->getListeningPort() << ";transport=tcp>\r\n"
	        << "Max-Forwards: 70\r\n"
	        << "Route: <" << proxyUri << ">\r\n"
	        << "Content-Length: 0\r\n\r\n";
	caller.mClient->sendRawRequest(request.str());

	// Expecting "503 Service Unavailable", as no outgoing transport could be determined.
	asserter.waitUntil(500ms, [&]() { return LOOP_ASSERTION(inviteAnswerStatus == 503); }).assert_passed();
}

/*
 * An AoR may be bound to aliased AoRs through the static-records file. A call towards the main AoR must be forked
 * towards the devices registered against the aliased AoRs.
 */
void staticRecordsAliasesForkingWithBackend(const map<string, string>& backendConfig) {
	const string domain = "sip.example.org";
	const string aliasAor = "sip:home@" + domain;
	const string indoorAor = "sip:indoor@" + domain;
	const TmpDir tmpDir{"static-records"};
	const auto staticRecordsFile = tmpDir.path() / "static-records";
	ofstream(staticRecordsFile) << "<" << aliasAor << "> <" << indoorAor << ">,<sip:phone@" << domain << ">";

	auto config = backendConfig;
	config["module::Registrar/static-records-file"] = staticRecordsFile.string();
	config["module::MediaRelay/enabled"] = "false";
	Server proxy{config};
	proxy.start();

	ClientBuilder builder{proxy.getAgent()};
	const auto callerClient = builder.make("sip:caller@" + domain);
	const auto indoorClient = builder.make(indoorAor);

	CoreAssert asserter{proxy, callerClient, indoorClient};
	callerClient->isRegistered(asserter).hard_assert_passed();
	indoorClient->isRegistered(asserter).hard_assert_passed();

	// The caller invites the aliased AoR, the INVITE must reach the device registered on one of the aliases.
	// CoreClient::call() asserts that the call is established and running with media exchanged on both ends.
	const auto aliasAddress = linphone::Factory::get()->createAddress(aliasAor);
	BC_HARD_ASSERT_NOT_NULL(aliasAddress);
	const auto call = callerClient->call(*indoorClient, aliasAddress);
	BC_HARD_ASSERT_NOT_NULL(call);

	BC_ASSERT(callerClient->endCurrentCall(*indoorClient));
}

void staticRecordsAliasesForkingInternalDbTest() {
	staticRecordsAliasesForkingWithBackend({});
}

void staticRecordsAliasesForkingRedisTest() {
	RedisServer redis{};
	staticRecordsAliasesForkingWithBackend({
	    {"module::Registrar/db-implementation", "redis"},
	    {"module::Registrar/redis-server-domain", "localhost"},
	    {"module::Registrar/redis-server-port", to_string(redis.port())},
	});
}

void acceptRegisterWithoutContactHeader() {
	Server proxy({
	    {"module::Registrar/reg-domains", "sip.example.org"},
	    {"module::DoSProtection/enabled", "false"},
	});
	proxy.start();

	const string sipUri("sip:user@sip.example.org");

	stringstream request{};
	request << "REGISTER sip.example.org SIP/2.0\r\n"
	        << "From: <" << sipUri << ">;tag=465687829\r\n"
	        << "To: <" << sipUri << ">\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 20 REGISTER\r\n"
	        << "Content-Length: 0\r\n\r\n";

	const auto result = processRequest(proxy.getAgent(), "Registrar", request.str());
	BC_ASSERT_CPP_EQUAL(result.mIncoming->getStatus(), 200);
}

void acceptRegOnResponseRegisterWithoutContactHeader() {
	Server proxy({
	    {"module::Registrar/reg-domains", "*.example.org"},
	    {"module::Registrar/reg-on-response", "true"},
	    {"inter-domain-connections/relay-reg-to-domains", "true"},
	    {"inter-domain-connections/relay-reg-to-domains-regex", "private.example.org"},
	    {"module::DoSProtection/enabled", "false"},
	});
	proxy.start();

	const string sipUri("sip:user@private.example.org");

	stringstream request{};
	request << "REGISTER anothersip.example.org SIP/2.0\r\n"
	        << "From: <" << sipUri << ">;tag=465687829\r\n"
	        << "To: <" << sipUri << ">\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 20 REGISTER\r\n"
	        << "Content-Length: 0\r\n\r\n";

	auto result = processRequest(proxy.getAgent(), "Registrar", request.str());
	BC_ASSERT_CPP_EQUAL(result.mIncoming->getStatus(), 100);
	BC_ASSERT_CPP_EQUAL(result.mRequestState, RequestState::SUSPENDED);
	// An event to be forwarded is returned.
	BC_ASSERT_TRUE(result.mReturnedEvent != nullptr);

	stringstream response{};
	response << "SIP/2.0 200 Registration successful\r\n"
	         << "From: <" << sipUri << ">;tag=465687829\r\n"
	         << "To: <" << sipUri << ">\r\n"
	         << "Call-ID: stub-call-id\r\n"
	         << "CSeq: 20 REGISTER\r\n"
	         << "Content-Length: 0\r\n\r\n";

	processResponse(result, "Registrar", response.str());
	BC_ASSERT_CPP_EQUAL(result.mIncoming->getStatus(), 200);
}

TestSuite _{
    "Register",
    {
        CLASSY_TEST(duplicatePushTokenRegisterInternalDbTest),
        CLASSY_TEST(duplicatePushTokenRegisterRedisTest),
        CLASSY_TEST(invalidContactInRequest),
        CLASSY_TEST(invalidContactInDb),
        CLASSY_TEST(minExpires),
        CLASSY_TEST(registerUserWithTooManyContactHeaders),
        CLASSY_TEST(clientCanDeleteExistingBindingWhenRegistering),
        CLASSY_TEST(registerSeveralContactsAtOnce),
        CLASSY_TEST(missingExpiresHeaderWithWildcardContactHeader),
        CLASSY_TEST(wildcardContactHeaderWithoutBinding),
        CLASSY_TEST(correctWildcardContactHeaderUsage),
        CLASSY_TEST(registerWithoutExpiryValueInRequest),
        CLASSY_TEST(uniqueEntryForSubsequentExactSameRegistrationsWithoutSipInstance),
        CLASSY_TEST(portHijackingProtection),
        CLASSY_TEST(staticRecordsAliasesForkingInternalDbTest),
        CLASSY_TEST(staticRecordsAliasesForkingRedisTest),
        CLASSY_TEST(acceptRegisterWithoutContactHeader),
        CLASSY_TEST(acceptRegOnResponseRegisterWithoutContactHeader),
    },
    SuiteDuration::Medium,
    Hooks().beforeEach([] {
	    responseReceived = 0;
	    expectedResponseReceived = 0;
	    doneBindings = 0;
	    expectedDoneBindings = 0;
	    fetchingDone = 0;
	    expectedFetchingDone = 0;
    }),
};
} // namespace
} // namespace flexisip::tester