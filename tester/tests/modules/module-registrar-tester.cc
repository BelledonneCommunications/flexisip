/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2025 Belledonne Communications SARL, All rights reserved.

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

#include "bctoolbox/tester.h"

#include "flexisip/module-registrar.hh"

#include "exceptions/bad-configuration.hh"
#include "registrar/extended-contact.hh"
#include "utils/server/proxy-server.hh"
#include "utils/successful-bind-listener.hh"
#include "utils/temp-file.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"

using namespace std;
using namespace sofiasip;
using namespace chrono_literals;

namespace flexisip::tester::module_registrar {

namespace {

void static_records_file_is_read_on_SIGUSR1() {
	const auto sendSignal = [pid = getpid()] {
		kill(pid, SIGUSR1); // No, this is not suicide
	};
	const auto aor = "sip:contact@domain";
	const auto contact1 = "<sip:127.0.0.1:5460>";
	const auto contact2 = "<sip:192.168.0.1:5160>";
	const auto contact3 = "<sip:192.168.0.2:3125>";
	const TempFile staticRecordsFile{};
	staticRecordsFile.writeStream() << "<" << aor << "> " << contact1 << "," << contact2 << "," << contact3;

	Server proxyServer({
	    {"module::Registrar/static-records-file", staticRecordsFile.getFilename()},
	    // Requesting bind on port 0 to let the kernel find any available port
	    {"global/transports", "sip:127.0.0.1:0"},
	});
	auto& root = *proxyServer.getRoot();
	proxyServer.start();
	auto& regDb = proxyServer.getAgent()->getRegistrarDb();
	const auto listener = std::make_shared<SuccessfulBindListener>();

	sendSignal();
	root.step(1ms);

	{
		regDb.fetch(SipUri(aor), listener);
		const auto& fetchedContacts = listener->mRecord->getExtendedContacts();
		BC_ASSERT_EQUAL(fetchedContacts.size(), 3, size_t, "%zx");
		const auto& last = **fetchedContacts.latest();
		BC_ASSERT_TRUE(url_cmp_all(last.mSipContact->m_url, sofiasip::Url(contact3).get()));
	}

	// Remove contact3
	staticRecordsFile.writeStream() << "<" << aor << "> " << contact1 << "," << contact2;
	sendSignal();
	root.step(1ms);

	{
		regDb.fetch(SipUri(aor), listener);
		const auto& fetchedContacts = listener->mRecord->getExtendedContacts();
		BC_ASSERT_EQUAL(fetchedContacts.size(), 2, size_t, "%zx");
		const auto& last = **fetchedContacts.latest();
		BC_ASSERT_TRUE(url_cmp_all(last.mSipContact->m_url, sofiasip::Url(contact2).get()));
	}
}

/*
 * Test that module::Registrar/max-contacts-per-registration value must be strictly positive.
 */
void maxContactsPerRegistrationParameter() {
	const pair<string, string> configName{"module::Registrar", "max-contacts-per-registration"};

	{
		Server proxy{{{configName.first + "/" + configName.second, "1"}}};
		proxy.start();
	}
	{
		Server proxy{{{configName.first + "/" + configName.second, "0"}}};
		BC_ASSERT_THROWN(proxy.start(), BadConfigurationValue);
	}
	{
		Server proxy{{{configName.first + "/" + configName.second, "-1"}}};
		BC_ASSERT_THROWN(proxy.start(), BadConfigurationValue);
	}
}

/**
 * Check if the module::Forward/params-to-remove parameter is applied to REGISTER requests
 *
 * It is only used when module::Registrar/reg-on-response is enabled and module::Registrar/enable-gruu is disabled.
 */
void regOnResponseContactCleaningNoGruu() {
	const string domain = "sip.example.org";

	Server proxy{
	    {
	        {"inter-domain-connections/accept-domain-registrations", "true"},
	        {"inter-domain-connections/relay-reg-to-domains", "true"},
	        {"inter-domain-connections/relay-reg-to-domains-regex", domain},
	        {"module::Registrar/reg-domains", "*"},
	        {"module::Forward/params-to-remove", "pn-test-remove pn-prid"},
	        {"module::Registrar/enable-gruu", "false"},
	        {"module::Registrar/reg-on-response", "true"},
	        {"module::DoSProtection/enabled", "false"},
	    },
	};
	proxy.start();
	const auto moduleRegistrar = dynamic_pointer_cast<ModuleRegistrar>(proxy.getAgent()->findModuleByRole("Registrar"));

	const auto proxyPort = proxy.getFirstPort();
	const string sipUri("sip:user@" + domain);
	ostringstream rawSipRegister{};
	rawSipRegister << "REGISTER sip:" + domain + " SIP/2.0\r\n"
	               << "Via: SIP/2.0/UDP 127.0.0.1:"s + proxyPort + ";branch=z9hG4bKQFeeH7Syv10rD;rport=" + proxyPort +
	                      "\r\n"
	               << "From: <" + sipUri + ">;tag=465687829\r\n"
	               << "To: <" + sipUri + ">\r\n"
	               << "Call-ID: 1053183492\r\n"
	               << "CSeq: 20 REGISTER\r\n"
	               << "Contact: <sip:user@127.0.0.1;pn-test-remove=test;pn-test-keep=keeping>\r\n"
	               << "Expires: 600\r\n"
	               << "Content-Length: 0\r\n\r\n";
	{
		auto pri = proxy.getFirstTransport(AF_INET);
		auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, rawSipRegister.str()),
		                                       tport_ref(pri));
		ev = moduleRegistrar->onRequest(std::move(ev));

		string params = SipUri(ev->getSip()->sip_contact->m_url).getParams();
		BC_ASSERT_CPP_EQUAL(ev->isTerminated(), false);
		BC_ASSERT_CPP_EQUAL(string::npos, params.find("pn-test-remove"));
		BC_ASSERT_CPP_NOT_EQUAL(string::npos, params.find("pn-test-keep"));
	}
}

/**
 * Check that a REGISTER request whose 'From' domain is not listed in module::Registrar/reg-domains
 * is passed to the next module instead of being silently dropped.
 */
void registerFromUnmanagedDomainIsPassedThrough() {
	const string managedDomain = "sip.example.org";
	const string unmanagedDomain = "sip.unmanaged.org";

	Server proxy{{{"module::Registrar/reg-domains", managedDomain}}};
	proxy.start();
	const auto moduleRegistrar = dynamic_pointer_cast<ModuleRegistrar>(proxy.getAgent()->findModuleByRole("Registrar"));

	const auto proxyPort = proxy.getFirstPort();
	const string sipUri("sip:user@" + unmanagedDomain);
	ostringstream rawSipRegister{};
	rawSipRegister << "REGISTER sip:" + unmanagedDomain + " SIP/2.0\r\n"
	               << "Via: SIP/2.0/UDP 127.0.0.1:"s + proxyPort + ";branch=z9hG4bKQFeeH7Syv10r;rport=" + proxyPort +
	                      "\r\n"
	               << "From: <" + sipUri + ">;tag=465687829\r\n"
	               << "To: <" + sipUri + ">\r\n"
	               << "Call-ID: 1053183492\r\n"
	               << "CSeq: 20 REGISTER\r\n"
	               << "Contact: <sip:user@127.0.0.1>\r\n"
	               << "Expires: 600\r\n"
	               << "Content-Length: 0\r\n\r\n"s;
	{
		auto pri = proxy.getFirstTransport(AF_INET);
		auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, rawSipRegister.str()),
		                                       tport_ref(pri));
		ev = moduleRegistrar->onRequest(std::move(ev));

		BC_ASSERT_PTR_NOT_NULL(ev);
		BC_ASSERT_FALSE(ev->isTerminated());
	}
}

/*
 * Check that the module::Forward/params-to-remove are removed from the Contact header of a REGISTER
 * forwarded to the upstream server when module::Registrar/reg-on-response is enabled and
 * module::Registrar/enable-gruu is disabled.
 */
void regOnResponseUniqueIdParamsAreKept() {
	const string domain = "sip.example.org";

	Server proxy{
	    {
	        {"inter-domain-connections/accept-domain-registrations", "true"},
	        {"inter-domain-connections/relay-reg-to-domains", "true"},
	        {"inter-domain-connections/relay-reg-to-domains-regex", domain},
	        {"module::Registrar/reg-domains", "*"},
	        {"module::Forward/params-to-remove", "pn-test-remove"},
	        {"module::Registrar/enable-gruu", "false"},
	        {"module::Registrar/reg-on-response", "true"},
	        {"module::DoSProtection/enabled", "false"},
	    },
	};
	proxy.start();
	const auto moduleRegistrar = dynamic_pointer_cast<ModuleRegistrar>(proxy.getAgent()->findModuleByRole("Registrar"));

	const auto proxyPort = proxy.getFirstPort();
	const string sipUri("sip:user@" + domain);
	ostringstream rawSipRegister{};
	rawSipRegister << "REGISTER sip:" + domain + " SIP/2.0\r\n"
	               << "Via: SIP/2.0/UDP 127.0.0.1:"s + proxyPort + ";branch=z9hG4bKQFeeH7Syv10rD;rport=" + proxyPort +
	                      "\r\n"
	               << "From: <" + sipUri + ">;tag=465687829\r\n"
	               << "To: <" + sipUri + ">\r\n"
	               << "Call-ID: 1053183493\r\n"
	               << "CSeq: 20 REGISTER\r\n"
	               << "Contact: <sip:user@127.0.0.1;pn-tok=Tok3n;line=a1b2c3;pn-test-remove=gone>;"
	                  "+sip.instance=\"<urn:uuid:9fa2a1c8-7cbb-4c0e-9f0d-6a3f2f1e5d44>\"\r\n"
	               << "Expires: 600\r\n"
	               << "Content-Length: 0\r\n\r\n";
	{
		auto pri = proxy.getFirstTransport(AF_INET);
		auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, rawSipRegister.str()),
		                                       tport_ref(pri));
		ev = moduleRegistrar->onRequest(std::move(ev));
		BC_ASSERT_CPP_EQUAL(ev->isTerminated(), false);
		const auto* contact = ev->getSip()->sip_contact;
		BC_ASSERT_PTR_NOT_NULL(contact);
		// Unique-id URI parameters must be kept.
		const string params = SipUri(contact->m_url).getParams();
		BC_ASSERT_CPP_NOT_EQUAL(string::npos, params.find("pn-tok=Tok3n"));
		BC_ASSERT_CPP_NOT_EQUAL(string::npos, params.find("line=a1b2c3"));
		// Unique-id contact header parameter must be kept too.
		BC_ASSERT_PTR_NOT_NULL(msg_header_find_param((msg_common_t*)contact, "+sip.instance"));
		// module::Forward/params-to-remove parameters must still be removed.
		BC_ASSERT_CPP_EQUAL(string::npos, params.find("pn-test-remove"));
	}
}

TestSuite _("RegistrarModule",
            {
                CLASSY_TEST(static_records_file_is_read_on_SIGUSR1),
                CLASSY_TEST(maxContactsPerRegistrationParameter),
                CLASSY_TEST(regOnResponseContactCleaningNoGruu),
                CLASSY_TEST(registerFromUnmanagedDomainIsPassedThrough),
                CLASSY_TEST(regOnResponseUniqueIdParamsAreKept),
            },
            SuiteDuration::Short);

} // namespace

} // namespace flexisip::tester::module_registrar