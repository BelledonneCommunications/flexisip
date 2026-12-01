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
    along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <memory>
#include <utility>
#include <vector>

#include "bctoolbox/ownership.hh"
#include "bctoolbox/tester.h"

#include "sofia-sip/msg_buffer.h"
#include "sofia-sip/sip_protos.h"

#include "exceptions/bad-configuration.hh"
#include "flexisip/sofia-wrapper/msg-sip.hh"
#include "sofia-wrapper/nta-agent.hh"
#include "sofia-wrapper/sip-header-private.hh"
#include "utils/bc-utils.hh"
#include "utils/listening-socket.hh"
#include "utils/server/proxy-server.hh"
#include "utils/string-utils.hh"
#include "utils/test-patterns/agent-test.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"
#include "utils/tls/certificate.hh"
#include "utils/tls/private-key.hh"
#include "utils/tmp-dir.hh"
#include "utils/transport/tls/tls-connection.hh"

using namespace std;

namespace flexisip::tester {
namespace {

class TransportsAndIsUsTest : public AgentTest {
private:
	void onAgentConfiguration(ConfigManager& cfg) override {
		AgentTest::onAgentConfiguration(cfg);

		filesystem::path pemPath = mTmpDir.path() / "agent.pem";
		const TlsPrivateKey privateKey{};
		const TlsCertificate certificate{privateKey};
		privateKey.writeToFile(pemPath);
		certificate.appendToFile(pemPath);

		auto* globalCfg = cfg.getRoot()->get<GenericStruct>("global");
		globalCfg->get<ConfigString>("tls-certificates-file")->set(mTmpDir.path() / "agent.pem");
		globalCfg->get<ConfigString>("tls-certificates-private-key")->set(mTmpDir.path() / "agent.pem");
		globalCfg->get<ConfigString>("tls-certificates-ca-file")->set(mTmpDir.path() / "cafile.pem");
		globalCfg->get<ConfigStringList>("transports")
		    ->set("sips:localhost:" + mFirstPort + ";maddr=127.0.0.2 sips:localhost:" + mSecondPort);
		globalCfg->get<ConfigStringList>("aliases")->set("localhost aRandomAlias 8.8.8.8");

		cfg.getRoot()->get<GenericStruct>("module::DoSProtection")->get<ConfigBoolean>("enabled")->set("true");
	}

	void testExec() override {
		// First transport
		BC_ASSERT_TRUE(mAgent->isUs("localhost", mFirstPort.c_str(), false));  // hostname
		BC_ASSERT_TRUE(mAgent->isUs("localhost.", mFirstPort.c_str(), false)); // hostname
		BC_ASSERT_TRUE(mAgent->isUs("127.0.0.1", mFirstPort.c_str(), false));  // resolved ipv4
		BC_ASSERT_TRUE(mAgent->isUs("::1", mFirstPort.c_str(), false));        // resolved ipv6
		BC_ASSERT_TRUE(mAgent->isUs("[::1]", mFirstPort.c_str(), false));      // resolved ipv6
		BC_ASSERT_TRUE(mAgent->isUs("127.0.0.2", mFirstPort.c_str(), false));  // maddr binding

		// Second transport
		BC_ASSERT_TRUE(mAgent->isUs("localhost", mSecondPort.c_str(), false));  // hostname
		BC_ASSERT_TRUE(mAgent->isUs("localhost.", mSecondPort.c_str(), false)); // hostname
		BC_ASSERT_TRUE(mAgent->isUs("127.0.0.1", mSecondPort.c_str(), false));  // resolved ipv4 or auto binding
		BC_ASSERT_TRUE(mAgent->isUs("::1", mSecondPort.c_str(), false));        // resolved ipv6 or auto binding
		BC_ASSERT_TRUE(mAgent->isUs("[::1]", mSecondPort.c_str(), false));      // resolved ipv6 or auto binding

		// With aliases
		BC_ASSERT_TRUE(mAgent->isUs("aRandomAlias", "evenWithABadPort", true));
		BC_ASSERT_TRUE(mAgent->isUs("8.8.8.8", "evenWithABadPort", true));

		// No match without aliases
		BC_ASSERT_FALSE(mAgent->isUs("localhost", "badPort", false));
		BC_ASSERT_FALSE(mAgent->isUs("badHost", mFirstPort.c_str(), false));

		// No match with aliases
		BC_ASSERT_FALSE(mAgent->isUs("anotherRandomAlias", mFirstPort.c_str(), true));

		// No match with host in aliases but not the correct port
		BC_ASSERT_FALSE(mAgent->isUs("localhost", "badPort", true));

		// No match with empty host
		BC_ASSERT_FALSE(mAgent->isUs("", mFirstPort.c_str(), true));
		BC_ASSERT_FALSE(mAgent->isUs(nullptr, mFirstPort.c_str(), true));

		// No match with empty port (compares with default port) when not checking aliases
		BC_ASSERT_FALSE(mAgent->isUs("localhost", "", false));
		BC_ASSERT_FALSE(mAgent->isUs("localhost", nullptr, false));

		// Match with empty port if host is in alias
		BC_ASSERT_TRUE(mAgent->isUs("localhost", "", true));
		BC_ASSERT_TRUE(mAgent->isUs("localhost", nullptr, true));
	}

	const string mFirstPort{to_string(pickFreePort())};
	const string mSecondPort{to_string(pickFreePort())};

	TmpDir mTmpDir{"TransportsAndIsUsTest"};
};

/**
 * Config based classes are used to customize RFC5626KeepAliveWithCRLF test.
 */
class TransportConfig {
public:
	virtual ~TransportConfig() = default;

	const string& getHost() const noexcept {
		return mHost;
	}
	const string& getPort() const noexcept {
		return mPort;
	}
	const string& getProtoName() const noexcept {
		return mProtoName;
	}
	auto useOutbound() const noexcept {
		return mUseOutbound;
	}

	/**
	 * Create and configure the TlsConnection object.
	 */
	virtual shared_ptr<TlsConnection> makeConnection() = 0;
	/**
	 * Configure the agent. It is usually used to populate the 'transport=' line.
	 */
	virtual void configureAgent(ConfigManager& cfg) {
		auto registrarCfg = cfg.getRoot()->get<GenericStruct>("module::Registrar");
		registrarCfg->get<ConfigValue>("enabled")->set("true");
		registrarCfg->get<ConfigValue>("reg-domains")->set("sip.example.org");
	}

protected:
	template <typename T>
	TransportConfig(T&& protoName) : mProtoName{std::forward<T>(protoName)} {}

	string mHost{"127.0.0.1"};               /**< Listening address of the Agent */
	string mPort{to_string(pickFreePort())}; /**< Listening port of the Agent */
	string mProtoName;       /**< String that describe the protocol used for the test ('TCP' or 'TLS'). */
	bool mUseOutbound{true}; /**< Place 'Supported: outbound' header in the REGISTER request. */
};

/**
 * Config to test TCP transport.
 */
class TcpConfig : public TransportConfig {
public:
	TcpConfig() : TransportConfig("TCP") {}

	shared_ptr<TlsConnection> makeConnection() override {
		return TlsConnection::make(mHost, mPort, "", "");
	}
	void configureAgent(ConfigManager& cfg) override {
		TransportConfig::configureAgent(cfg);
		ostringstream transport{};
		transport << "sip:" << mHost << ":" << mPort << ";transport=tcp";
		auto* globalCfg = cfg.getRoot()->get<GenericStruct>("global");
		globalCfg->get<ConfigStringList>("transports")->set(transport.str());
	}
};

/**
 * Base class for Config object that allows to test TLS transports.
 */
class TlsConfig : public TransportConfig {
public:
	TlsConfig() : TransportConfig("TLS") {}

	shared_ptr<TlsConnection> makeConnection() override {
		return TlsConnection::make(mHost, mPort);
	}
	void configureAgent(ConfigManager& cfg) override {
		TransportConfig::configureAgent(cfg);
		ostringstream transport{};
		transport << "sips:" << mHost << ":" << mPort;

		auto* globalCfg = cfg.getRoot()->get<GenericStruct>("global");
		globalCfg->get<ConfigStringList>("transports")->set(transport.str());

		auto certfile = static_cast<string>(bc_tester_get_resource_dir_prefix()) + "/cert/self.signed.cert.test.pem";
		auto keyfile = static_cast<string>(bc_tester_get_resource_dir_prefix()) + "/cert/self.signed.key.test.pem";

		globalCfg->get<ConfigString>("tls-certificates-file")->set(certfile);
		globalCfg->get<ConfigString>("tls-certificates-private-key")->set(keyfile);
	}
};

/**
 * Config to test the transport specified with 'cluster/internal-transport' parameter.
 */
class InternalTransportConfig : public TransportConfig {
public:
	InternalTransportConfig() : TransportConfig("TCP") {}

	shared_ptr<TlsConnection> makeConnection() override {
		return TlsConnection::make(mHost, mPort, "", "");
	}
	void configureAgent(ConfigManager& cfg) override {
		TransportConfig::configureAgent(cfg);
		ostringstream transport{};
		transport << "sip:" << mHost << ":" << mPort << ";transport=tcp";
		auto* globalCfg = cfg.getRoot()->get<GenericStruct>("global");
		globalCfg->get<ConfigStringList>("transports")->set("");

		auto* clusterCfg = cfg.getRoot()->get<GenericStruct>("cluster");
		clusterCfg->get<ConfigValue>("enabled")->set("true");
		clusterCfg->get<ConfigValue>("internal-transport")->set(transport.str());
	}
};

/**
 * Config to test that no PONG is sent by the proxy if the client hasn't declared to
 * support 'outbound' feature.
 */
class OutboundNotSupported : public TcpConfig {
public:
	OutboundNotSupported() {
		mUseOutbound = false;
	}
};

class TransportTest : public AgentTest {
protected:
	unique_ptr<TransportConfig> mConfig;

	TransportTest(unique_ptr<TransportConfig>&& config) : mConfig(std::move(config)) {}

	shared_ptr<TlsConnection> connect() {
		auto conn = mConfig->makeConnection();
		SLOGD << "Connecting on " << mConfig->getHost() << ":" << mConfig->getPort() << " using "
		      << mConfig->getProtoName();
		conn->connectAsync(*mRoot, []() {});
		BC_HARD_ASSERT_TRUE(waitFor([&conn]() { return conn->isConnected(); }, 1s));
		return conn;
	}

	sofiasip::MsgSip sendRegister(TlsConnection& conn, const char* cseq, const string instanceId = "") {
		const auto localPort = conn.getLocalPort();
		const auto& protoName = mConfig->getProtoName();
		const auto transport = StringUtils::toLower(protoName);
		const auto supportedHeader = mConfig->useOutbound() ? "Supported: outbound\r\n" : "";

		ostringstream reqStream{};
		reqStream << "REGISTER sip:127.0.0.1:" << mConfig->getPort() << ";transport=" << transport << " SIP/2.0\r\n"
		          << "Via: SIP/2.0/" << protoName << " 127.0.0.1:" << localPort
		          << ";rport;branch=z9hG4bKg75aK9eUg15NS\r\n"
		          << "Max-Forwards: 70\r\n"
		          << "From: sip:user@sip.example.org;tag=5Nm3000eSje9a\r\n"
		          << "To: sip:user@sip.example.org\r\n"
		          << "Call-ID: 50573f6b-7d6d-123b-5b92-04d4c4159ac6\r\n"
		          << "CSeq: " << cseq << " REGISTER\r\n"
		          << "Contact: <sip:user@127.0.0.1:" << localPort << ">;transport=" << transport << instanceId << "\r\n"
		          << "Expires: 600\r\n"
		          << supportedHeader << "Content-Length: 0\r\n"
		          << "\r\n";
		const auto req = reqStream.str();

		SLOGD << "Sending request:\n" << req;
		const auto nwritten = conn.write(req);
		BC_ASSERT_EQUAL(nwritten, req.size(), int, "%i");
		BC_HARD_ASSERT_TRUE(nwritten == static_cast<int>(req.size()));

		sofiasip::MsgSip msg(ownership::owned(msg_create(sip_default_mclass(), 0)));
		constexpr auto bufSize = 1024;
		auto buf = msg_buf_alloc(msg.getMsg(), bufSize);
		const auto responseReceived = waitFor(
		    [&msg, &buf, &conn]() {
			    const auto nread = conn.read(buf, bufSize);
			    BC_HARD_ASSERT_TRUE(nread >= 0);
			    if (nread > 0) {
				    msg_buf_commit(msg.getMsg(), nread, 1);
				    return true;
			    }
			    return false;
		    },
		    1s);
		BC_HARD_ASSERT_TRUE(responseReceived);
		BC_HARD_ASSERT_TRUE(msg_extract(msg.getMsg()) > 0);

		return msg;
	}

private:
	// Private methods
	void onAgentConfiguration(ConfigManager& cfg) override {
		AgentTest::onAgentConfiguration(cfg);
		mConfig->configureAgent(cfg);
	}
};

/**
 * Check that the Agent answers to CRLF-based ping request.
 * 1. Instantiate an agent listening on localhost
 * 2. Make a simple client TCP/TLS connection by using TlsConnection object.
 * 3. Send a double CRLF sequence and wait for a single CRLF sequence as response.
 *
 * This is a generic test which need to be customized by given a Config object
 * on construction. Available Config class are declared as subclasses.
 */
class RFC5626KeepAliveWithCRLFBase : public TransportTest {
protected:
	RFC5626KeepAliveWithCRLFBase(unique_ptr<TransportConfig>&& config) : TransportTest(std::move(config)) {}

private:
	// Private methods
	void testExec() override {
		auto conn = connect();

		SLOGD << "Send register to the agent and wait for successful response";
		doRegistration(*conn);

		SLOGD << "Sending double CRLF";
		BC_HARD_ASSERT_TRUE(conn->write("\r\n\r\n") > 0);

		SLOGD << "Waiting for reception of a single CRLF";
		auto pongReceived = [&conn]() {
			vector<char> readData{};
			conn->read(readData, 2);
			if (readData.size() > 0) {
				string readDataStr{readData.cbegin(), readData.cend()};
				if (readDataStr == "\r\n") return true;
			}
			return false;
		};
		if (mConfig->useOutbound()) {
			BC_HARD_ASSERT_TRUE(waitFor(pongReceived, 1s));
		} else {
			BC_HARD_ASSERT_FALSE(waitFor(pongReceived, 1s));
		}
	}

	void doRegistration(TlsConnection& conn) {
		const auto msg =
		    sendRegister(conn, "966679804", ";+sip.instance=\"<urn:uuid:61643831-6465-4037-a135-356537616633>\"");

		const auto sip = msg.getSip();
		BC_HARD_ASSERT_TRUE(sip->sip_status != nullptr);
		BC_ASSERT_EQUAL(sip->sip_status->st_status, 200, int, "%i");
		BC_HARD_ASSERT_TRUE(sip->sip_status->st_status == 200);
		BC_HARD_ASSERT_TRUE(sip->sip_cseq->cs_method == sip_method_register);
	}
};

class CSeqIsCheckedOnRegisterWithoutInstanceId : public TransportTest {
public:
	CSeqIsCheckedOnRegisterWithoutInstanceId() : TransportTest(make_unique<TcpConfig>()) {}

private:
	void testExec() override {
		auto conn = connect();
		{ // REGISTERing without Instance-ID will follow the rules of the RFC 3261
			const auto msg = sendRegister(*conn, "2");

			const auto sip = msg.getSip();
			BC_HARD_ASSERT_TRUE(sip->sip_status != nullptr);
			BC_ASSERT_EQUAL(sip->sip_status->st_status, 200, int, "%i");
			BC_HARD_ASSERT_TRUE(sip->sip_status->st_status == 200);
			BC_HARD_ASSERT_TRUE(sip->sip_cseq->cs_method == sip_method_register);
		}
		{ // Sending a REGISTER with the same Call-ID but a lesser CSeq is invalid (<)
			const auto msg = sendRegister(*conn, "1");

			const auto sip = msg.getSip();
			BC_HARD_ASSERT_TRUE(sip->sip_status != nullptr);
			BC_ASSERT_EQUAL(sip->sip_status->st_status, 400, int, "%i");
			BC_HARD_ASSERT_TRUE(sip->sip_cseq->cs_method == sip_method_register);
		}
		{ // ...Or with the same CSeq (==)
			const auto msg = sendRegister(*conn, "2");

			const auto sip = msg.getSip();
			BC_HARD_ASSERT_TRUE(sip->sip_status != nullptr);
			BC_ASSERT_EQUAL(sip->sip_status->st_status, 400, int, "%i");
			BC_HARD_ASSERT_TRUE(sip->sip_cseq->cs_method == sip_method_register);
		}
	}
};

/**
 * Helper template class to easily instantiate RFC5626KeepAliveWithCRLFBase with
 * the given Config instance.
 */
template <typename ConfigT>
class RFC5626KeepAliveWithCRLF : public RFC5626KeepAliveWithCRLFBase {
public:
	RFC5626KeepAliveWithCRLF() : RFC5626KeepAliveWithCRLFBase{make_unique<ConfigT>()} {}
};

class ReplyToOptionRequestTest : public AgentTest {
private:
	// Private methods
	void onAgentConfiguration(ConfigManager& cfg) override {
		const auto* globalSection = cfg.getRoot()->get<GenericStruct>("global");
		globalSection->get<ConfigValue>("transports")->set(mProxyURI);
		globalSection->get<ConfigValue>("aliases")->set("localhost "s + kDomain);
	}

	void testExec() override {
		using namespace sofiasip;

		const auto fromURI = "sip:alice@"s + kDomain;
		const auto toURI = "sip:"s + kDomain;
		const auto& requestURI = toURI;

		// Creating the SIP message
		auto optionRequest = make_unique<MsgSip>();
		optionRequest->makeAndInsert<SipHeaderRequest>(sip_method_options, requestURI);
		optionRequest->makeAndInsert<SipHeaderFrom>(fromURI, "dummyTag");
		optionRequest->makeAndInsert<SipHeaderTo>(toURI);
		optionRequest->makeAndInsert<SipHeaderCallID>(kDomain);
		optionRequest->makeAndInsert<SipHeaderCSeq>(20u, sip_method_options);

		// Instantiate the client and send the request through an outgoing transaction
		auto client = NtaAgent{mRoot, "sip:127.0.0.1:0"};
		auto transaction = client.createOutgoingTransaction(std::move(optionRequest), mProxyURI);

		// Wait for the transaction completion and check that the server has replied 200.
		BC_ASSERT_TRUE(waitFor([transaction]() { return transaction->isCompleted(); }, 1s));
		BC_ASSERT_CPP_EQUAL(transaction->getStatus(), 200);
	}

	// Private attributes
	static constexpr auto kDomain = "sip.example.org";

	const std::string mProxyURI{"sip:"s + kDomain + ":" + to_string(pickFreePort()) + ";maddr=127.0.0.1;transport=tcp"};
};

void proxyDoesNotStartWithInvalidCertificates() {
	auto dir = TmpDir("certs-");
	const auto keyPath = dir.path() / "key.pem";
	const auto certPath = dir.path() / "cert.pem";
	const TlsPrivateKey privateKey{};
	const TlsCertificate expiredCertificate{privateKey, -1};
	privateKey.writeToFile(keyPath);
	expiredCertificate.writeToFile(certPath);

	const auto ciphers = "HIGH:!SSLv2:!SSLv3:!TLSv1:!EXP:!ADH:!RC4:!3DES:!aNULL:!eNULL";

	Server proxy{{
	    {"global/transports", "sips:127.0.0.1:0"},
	    {"global/tls-certificates-file", certPath},
	    {"global/tls-certificates-private-key", keyPath},
	    {"global/tls-ciphers", ciphers},
	}};

	BC_ASSERT_THROWN(proxy.start(), std::runtime_error);
}

void invalidNetworkParameterUsage() {
	const string ipv4{"sip:127.0.0.1:0;transport=tcp;"};
	const string domain{"sip:sip.example.org;maddr=127.0.0.1;transport=tcp;"};

	for (const auto& tport : {ipv4, domain}) {
		// Unexpected value in network parameter.
		{
			Server proxy{{{"global/transports", tport + "network=unexpected"}}};
			BC_ASSERT_THROWN(proxy.start(), BadConfiguration);
		}
		// Domain name in network parameter.
		{
			Server proxy{{{"global/transports", tport + "network=sip.example.org/12"}}};
			BC_ASSERT_THROWN(proxy.start(), BadConfiguration);
		}
		// Invalid mask value.
		{
			Server proxy{{{"global/transports", tport + "network=10.0.1.0/24,127.0.0.0/42"}}};
			BC_ASSERT_THROWN(proxy.start(), BadConfiguration);
		}
		// Missing element after comma.
		{
			Server proxy{{{"global/transports", tport + "network=127.0.0.0/24,10.0.1.0/24,"}}};
			BC_ASSERT_THROWN(proxy.start(), BadConfiguration);
		}
		// IPv6 in network parameter.
		{
			Server proxy{{{"global/transports", tport + "network=[::1]/12,[::1]/24"}}};
			BC_ASSERT_THROWN(proxy.start(), BadConfiguration);
		}
		// Invalid default value.
		{
			Server proxy{{{"global/transports", tport + "network=0.0.0.0/24"}}};
			BC_ASSERT_THROWN(proxy.start(), BadConfiguration);
		}
		// Duplicated network addresses.
		{
			Server proxy{{{"global/transports", tport + "network=10.0.1.0/24,10.1.0.0/16,10.0.1.0/24"}}};
			BC_ASSERT_THROWN(proxy.start(), BadConfiguration);
		}
	}
	// Usage of the network parameter with IPv6 is not supported.
	{
		// Added try/catch as some machines may not have IPv6 enabled.
		try {
			const string ipv6{"sip:[::1]:0;transport=tcp;"};
			Server proxy{{{"global/transports", ipv6 + "network=127.0.0.0/24,10.0.1.0/24"}}};
			proxy.start();

			auto* primaries = tport_primaries(nta_agent_tports(proxy.getAgent()->getSofiaAgent()));
			for (tport_t* primary = primaries; primary != nullptr; primary = tport_next(primary))
				BC_ASSERT(tport_has_network(primary) == false);
		} catch (const exception& exception) {
			LOGE_CTX("Agent") << "Non-fatal error: " << exception.what();
		}
	}
	// Usage of the network parameter with the '*' host is not supported.
	{
		const string wildcard{"sip:*:0;transport=tcp;"};
		Server proxy{{{"global/transports", wildcard + "network=127.0.0.0/24,10.0.1.0/24"}}};
		proxy.start();

		sofiasip::Home home{};
		const auto* primaries = tport_primaries(nta_agent_tports(proxy.getAgent()->getSofiaAgent()));
		for (const auto* primary = primaries; primary != nullptr; primary = tport_next(primary)) {
			if (tport_has_network(primary))
				BC_ASSERT_STRING_EQUAL(tport_network_str(home.home(), primary), "0.0.0.0/0");
		}
	}
}

void validNetworkParameterUsage() {
	sofiasip::Home home{};
	const auto* firstNetwork = "10.0.1.0/24";
	const auto* secondNetwork = "10.1.0.0/16,10.2.0.0/16";
	// Usage with IPv4.
	{
		const string first{"sip:127.0.0.1:0;transport=tcp;network="s + firstNetwork};
		const string second{"sip:127.0.0.2:0;transport=udp;network="s + secondNetwork};
		Server proxy{{{"global/transports", first + " " + second}}};
		proxy.start();

		const auto* primaries = tport_primaries(nta_agent_tports(proxy.getAgent()->getSofiaAgent()));
		BC_ASSERT_STRING_EQUAL(tport_network_str(home.home(), primaries), firstNetwork);
		BC_ASSERT_STRING_EQUAL(tport_network_str(home.home(), tport_next(primaries)), secondNetwork);
	}
	// Usage with domain.
	{
		const string first{"sip:localhost:0;transport=tcp;network="s + firstNetwork};
		const string second{"sip:sip.example.org:0;maddr=127.0.0.2;transport=udp;network="s + secondNetwork};
		Server proxy{{{"global/transports", first + " " + second}}};
		proxy.start();

		const auto* primaries = tport_primaries(nta_agent_tports(proxy.getAgent()->getSofiaAgent()));

		// Count the number of primary transports (some machines may not have IPv6 enabled, so resolving localhost does
		// not always produce the same results).
		int nb = 0;
		const auto* primary = primaries;
		while (primary != nullptr) {
			primary = tport_next(primary);
			nb++;
		}

		if (nb == 3) {
			BC_ASSERT(tport_network_str(home.home(), primaries) == nullptr); // IPv6 transport.
			BC_ASSERT_STRING_EQUAL(tport_network_str(home.home(), tport_next(primaries)), firstNetwork);
			BC_ASSERT_STRING_EQUAL(tport_network_str(home.home(), tport_next(tport_next(primaries))), secondNetwork);
		} else {
			BC_ASSERT_STRING_EQUAL(tport_network_str(home.home(), primaries), firstNetwork);
			BC_ASSERT_STRING_EQUAL(tport_network_str(home.home(), tport_next(primaries)), secondNetwork);
		}
	}
}

using TCP = TcpConfig;
using TLS = TlsConfig;
using InternalTransport = InternalTransportConfig;

TestSuite _{
    "Agent",
    {
#if !__APPLE__
        CLASSY_TEST(TransportsAndIsUsTest),
#endif
        CLASSY_TEST(CSeqIsCheckedOnRegisterWithoutInstanceId),
        CLASSY_TEST(RFC5626KeepAliveWithCRLF<TCP>),
        CLASSY_TEST(RFC5626KeepAliveWithCRLF<TLS>),
        CLASSY_TEST(RFC5626KeepAliveWithCRLF<InternalTransport>),
        CLASSY_TEST(RFC5626KeepAliveWithCRLF<OutboundNotSupported>),
        CLASSY_TEST(ReplyToOptionRequestTest),
        CLASSY_TEST(proxyDoesNotStartWithInvalidCertificates),
        CLASSY_TEST(invalidNetworkParameterUsage),
        CLASSY_TEST(validNetworkParameterUsage),
    },
    SuiteDuration::Short,
};

} // namespace
} // namespace flexisip::tester