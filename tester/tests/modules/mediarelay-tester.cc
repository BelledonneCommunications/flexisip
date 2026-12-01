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

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "bctoolbox/tester.h"
#include "flexisip/logmanager.hh"
#include "linphone++/call.hh"
#include "ortp/rtp.h"

#include "flexisip/sofia-wrapper/sdp-parser.hh"

#include "exceptions/bad-configuration.hh"
#include "mediarelay.hh"
#include "ortp/rtpsession.h"
#include "sdp-modifier.hh"
#include "transaction/outgoing-transaction.hh"
#include "utils/asserts.hh"
#include "utils/call-builder.hh"
#include "utils/client-builder.hh"
#include "utils/client-call.hh"
#include "utils/core-assert.hh"
#include "utils/server/injected-module-info.hh"
#include "utils/server/proxy-server.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"
#include "utils/variant-utils.hh"

using namespace std;

namespace flexisip::tester {

namespace {

const std::map<std::string, std::string> CONFIG{
    {"global/transports", "sip:127.0.0.1:0 sip:[::1]:0"},
    {"module::MediaRelay/enabled", "true"},
    {"module::MediaRelay/prevent-loops", "false"}, // Allow loopback to localnetwork
    {"module::Registrar/enabled", "true"},
    {"module::Registrar/reg-domains", "sip.example.org"},
};

/**
 * Set the RTP and RTCP ports range and start the proxy if the range contains at least 2 values. An exception is thrown
 * otherwise.
 */
void startServerWithPortRange(const int minPort, const int maxPort, bool isValid) {
	auto configWithPorts = CONFIG;
	configWithPorts.emplace("module::MediaRelay/sdp-port-range", to_string(minPort) + "-" + to_string(maxPort));
	Server server(configWithPorts);
	if (!isValid) {
		BC_ASSERT_THROWN(server.start(), BadConfiguration);
		return;
	}
	server.start();
}

/**
 * Check the bounds of the RTP and RTCP ports range depending on the configuration.
 */
void serverDoesNotStartIfInvalidRtpPortRange() {

	// Invalid range is empty because maxPort < minPort.
	startServerWithPortRange(2048, 2047, false);

	// Valid port range set to [2048, 2049].
	startServerWithPortRange(2048, 2049, true);

	// Valid port range set to [2048, 2049].
	startServerWithPortRange(2048, 2050, true);

	// Valid port range set to [2048, 2049].
	startServerWithPortRange(2047, 2049, true);

	// Invalid range is empty because the minimal even value is minPort + 1 and the maximal odd value is maxPort -1.
	startServerWithPortRange(2047, 2048, false);
}

/**
 * Iterate on port offsets and check that all even ports are drawn in the range [minPort, maxPort[.
 */
void checkPossibleRtpPorts() {
	int minPort{48};
	int maxPort{57};
	vector<int> shuffledOffsets{2, 0, 4, 1, 3};
	PortHelper portHelper(minPort, shuffledOffsets);
	int startIndex = portHelper.getCurrentIndex();
	set<int> evenPorts;
	// Check that all even ports are drawn.
	for (int i = 0; i < static_cast<int>(shuffledOffsets.size()); ++i) {
		evenPorts.insert(portHelper.getRandomPort(startIndex + i));
		BC_ASSERT_LOWER(portHelper.getCurrentIndex(), static_cast<int>(shuffledOffsets.size()) - 1, int, "%d");
	}
	BC_ASSERT_CPP_EQUAL(evenPorts.size(), shuffledOffsets.size());
	BC_ASSERT_GREATER(*evenPorts.begin(), minPort, int, "%d");
	BC_ASSERT_LOWER_STRICT(*evenPorts.rbegin(), maxPort, int, "%d");
	// Check that the current index loops and no ports are drawn outside the range.
	for (int i = 0; i < 3; ++i) {
		evenPorts.insert(portHelper.getRandomPort(startIndex + i));
		BC_ASSERT_LOWER(portHelper.getCurrentIndex(), static_cast<int>(shuffledOffsets.size()) - 1, int, "%d");
	}
	BC_ASSERT_CPP_EQUAL(evenPorts.size(), shuffledOffsets.size());
	BC_ASSERT_GREATER(*evenPorts.begin(), minPort, int, "%d");
	BC_ASSERT_LOWER_STRICT(*evenPorts.rbegin(), maxPort, int, "%d");
}

/**
 * Freeswitch has been witnessed to provide ICE candidates in its responses (183 & 200) even when the INVITE did *not*
 * contain any ICE candidate. The media relay was thrown off by this and assumed the call was using ICE, so it did not
 * properly masquerade the SDP, resulting in one side not getting audio.
 */
void ice_candidates_in_response_only() {
	InjectedHooks hooks{
	    .onResponse =
	        [](auto&& responseEvent) {
		        auto& message = *responseEvent->getMsgSip();
		        const auto sip = message.getSip();
		        if (sip->sip_status->st_status != 200) return std::move(responseEvent);
		        if (sip->sip_cseq->cs_method != sip_method_invite) return std::move(responseEvent);

		        auto msg = message.getMsg();
		        const auto sdpModifier = SdpModifier::createFromSipMsg(message.getHome(), sip);
		        BC_ASSERT_TRUE(sdpModifier != nullptr);
		        const auto mediaLine = sdpModifier->mSession->sdp_media;
		        // Break the media port on purpose.
		        // This media is never going to reach its destination unless the media relay fixes it.
		        constexpr decltype(mediaLine->m_port) NEVER_GOING_TO_ANSWER = 666;
		        mediaLine->m_port = NEVER_GOING_TO_ANSWER;
		        // Inject some fake ICE candidates, as if the UA had answered them in its 200 Ok response.
		        sdpModifier->addMediaAttribute(
		            mediaLine, "candidate",
		            "1859934665 1 udp 2130706431 2604:a880:4:1d0::76b:0 24028 typ host generation 0");
		        sdpModifier->addMediaAttribute(
		            mediaLine, "candidate",
		            "6796095525 2 udp 2130706430 2604:a880:4:1d0::76b:0 27151 typ host generation 0");
		        BC_ASSERT_TRUE(sdpModifier->update(msg, sip) != -1);
		        return std::move(responseEvent);
	        },
	};
	Server server(CONFIG, &hooks);
	server.start();
	ClientBuilder builder{server.getAgent()};
	builder.setTransport(linphone::TransportType::Tcp);
	auto nelly = builder.build("sip:Nelly@sip.example.org");
	auto lola = builder.build("sip:Lola@sip.example.org");

	nelly.call(lola);
}

class CheckForIceCandidatesInResponse : public linphone::CoreListener {
public:
	void onCallStateChanged(const std::shared_ptr<linphone::Core>&,
	                        const std::shared_ptr<linphone::Call>& call,
	                        linphone::Call::State state,
	                        const std::string&) override {
		switch (state) {
			case linphone::Call::State::Connected:
				BC_ASSERT_TRUE(
				    call->getRemoteParams()->hasCustomSdpMediaAttribute(linphone::StreamType::Audio, "candidate"));
				break;
			default:
				break;
		}
	}
};

// Set up an audio call between two cores with ICE enabled on both.
// Verify that the media relay does not redact the candidates out of the answer
void ice_candidates_are_not_erased_in_a_valid_context() {
	Server server(CONFIG);
	server.start();
	ClientBuilder builder{server.getAgent()};
	builder.setTransport(linphone::TransportType::Tcp).setIce(OnOff::On);
	auto nelly = builder.build("sip:Nelly@sip.example.org");
	auto lola = builder.build("sip:Lola@sip.example.org");
	nelly.addListener(std::make_shared<CheckForIceCandidatesInResponse>());

	nelly.call(lola);
}

void relay_candidates_should_not_be_added_to_ice_reinvites() {
	const auto& noCandidateFound = "<No ICE relay candidate found>"s;
	auto anyRelayCandidate = noCandidateFound;
	auto hooks = InjectedHooks{
	    .injectAfterModule = "MediaRelay",
	    .onRequest =
	        [&](auto&& request) {
		        using namespace sofiasip;

		        const auto* sip = request->getSip();
		        if (sip->sip_request->rq_method != sip_method_invite) return std::move(request);

		        const auto* sipPayload = sip->sip_payload;
		        auto sdpParser = SdpParser::parse({sipPayload->pl_data, sipPayload->pl_len});
		        auto& sdpSession = EXPECT_VARIANT(reference_wrapper<SdpSession>).in(sdpParser->session()).get();
		        for (auto& media : sdpSession.medias()) {
			        for (const auto& attribute : media.attributes().find("candidate")) {
				        const auto& value = attribute.value();
				        if (value.find("typ relay") == string_view::npos) continue;

				        // Found an ICE candidate added by the media relay. Let's stop here
				        anyRelayCandidate = value;
				        return std::move(request);
			        }
		        }
		        return std::move(request);
	        },
	};
	auto server = Server(CONFIG, &hooks);
	server.start();
	auto builder = ClientBuilder(server.getAgent());
	builder.setTransport(linphone::TransportType::Tcp)
	    .setIce(OnOff::On)
	    .setVideoReceive(OnOff::On)
	    .setVideoSend(OnOff::On);
	auto inviter = builder.build("sip:inviter@sip.example.org");
	auto recipient = builder.build("sip:recipient@sip.example.org");
	auto asserter = CoreAssert(inviter, server, recipient);

	const auto& call = inviter.invite(recipient);
	BC_HARD_ASSERT(call != nullptr);
	BC_HARD_ASSERT(recipient.hasReceivedCallFrom(inviter, asserter).assert_passed());
	recipient.getCurrentCall()->accept();
	// Initial INVITE contains relay candidates
	BC_ASSERT(!anyRelayCandidate.empty());
	anyRelayCandidate = noCandidateFound;

	asserter
	    .iterateUpTo(
	        120, [&] { return LOOP_ASSERTION(call->getState() == linphone::Call::State::Updating); }, 2700ms)
	    .assert_passed();
	// ICE re-INVITE does not contain relay candidates
	BC_ASSERT_CPP_EQUAL(anyRelayCandidate, noCandidateFound);
	anyRelayCandidate = noCandidateFound;

	// Video re-INVITE
	asserter
	    .iterateUpTo(
	        3,
	        [&] {
		        // Wait for ICE reinvite to complete
		        return LOOP_ASSERTION(call->getState() == linphone::Call::State::StreamsRunning);
	        },
	        750ms)
	    .assert_passed();
	const auto& enableVideo = call->getCore()->createCallParams(call);
	enableVideo->enableVideo(true);
	call->update(enableVideo);
	asserter
	    .iterateUpTo(
	        5, [&] { return LOOP_ASSERTION(call->getState() == linphone::Call::State::StreamsRunning); }, 600ms)
	    .assert_passed();
	// Video re-INVITE contains relay candidates
	BC_ASSERT(!anyRelayCandidate.empty());
	anyRelayCandidate = noCandidateFound;

	asserter.iterateUpTo(
	            120, [&] { return LOOP_ASSERTION(call->getState() == linphone::Call::State::Updating); }, 4s)
	    .assert_passed();
	// Video ICE re-INVITE does not contain relay candidates
	BC_ASSERT_CPP_EQUAL(anyRelayCandidate, noCandidateFound);
}

/*
 * Test address masquerading in SDP.
 *
 * A call (audio-only) is established between an inviter and a recipient.
 * Later on, the call is updated (audio and video).
 * Test that address masquerading is correctly applied to INVITE and re-INVITE requests along with their corresponding
 * responses.
 */
void address_masquerading_in_sdp_with_call_update() {
	using namespace sofiasip;
	string hostAfterRequest = "unexpected"s;
	string hostAfterResponse = "unexpected"s;
	const auto getHostInMediaConnection = [](const sip_t* sip, string& host) {
		// Get SDP session.
		const auto* sipPayload = sip->sip_payload;
		BC_HARD_ASSERT(sipPayload != nullptr);
		const auto sdpParser = SdpParser::parse({sipPayload->pl_data, sipPayload->pl_len});
		auto& session = EXPECT_VARIANT(reference_wrapper<SdpSession>).in(sdpParser->session()).get();

		if (sip->sip_cseq->cs_seq == 20) {
			auto& media = *(session.medias().begin());
			BC_HARD_ASSERT_CPP_EQUAL(media.typeName(), "audio"); // media descriptor for audio is on first line
			host = (*media.connections().begin()).address();
		}
		if (sip->sip_cseq->cs_seq == 22) {
			auto& media = *(++session.medias().begin());
			BC_HARD_ASSERT_CPP_EQUAL(media.typeName(), "video"); // media descriptor for video is on second line
			host = (*media.connections().begin()).address();
		}
	};
	auto hooks = InjectedHooks{
	    .injectAfterModule = "MediaRelay",
	    .onRequest =
	        [&](auto&& request) {
		        const auto* sip = request->getSip();
		        if (!sip or !sip->sip_request or sip->sip_request->rq_method != sip_method_invite or !sip->sip_cseq) {
			        return std::move(request);
		        }
		        getHostInMediaConnection(sip, hostAfterRequest);
		        return std::move(request);
	        },
	    .onResponse =
	        [&](auto&& response) {
		        const auto* sip = response->getSip();
		        if (!sip or !sip->sip_cseq or sip->sip_cseq->cs_method != sip_method_invite or !sip->sip_status or
		            sip->sip_status->st_status != 200) {
			        return std::move(response);
		        }
		        getHostInMediaConnection(sip, hostAfterResponse);
		        return std::move(response);
	        },
	};

	// Server configuration.
	const auto serverIPAddress = "127.0.0.2"s;
	auto config = map<string, string>{{"global/transports", "sip:" + serverIPAddress + ":0"}};
	config.merge(map<string, string>{CONFIG});

	// Instantiate server and clients.
	auto server = Server(config, &hooks);
	server.start();
	auto builder = ClientBuilder(server.getAgent());
	builder.setTransport(linphone::TransportType::Tcp)
	    .setIce(OnOff::On)
	    .setVideoReceive(OnOff::On)
	    .setVideoSend(OnOff::On);
	auto inviter = builder.build("sip:inviter@sip.example.org");
	auto recipient = builder.build("sip:recipient@sip.example.org");
	auto asserter = CoreAssert(inviter, server, recipient);

	// Initiate call.
	const auto& call = inviter.invite(recipient);
	BC_HARD_ASSERT(call != nullptr);
	recipient.hasReceivedCallFrom(inviter, asserter).hard_assert_passed();
	recipient.getCurrentCall()->accept();
	asserter.iterateUpTo(
	            0x20, [&] { return LOOP_ASSERTION(call->getState() == linphone::Call::State::Updating); }, 2s)
	    .hard_assert_passed();
	asserter
	    .iterateUpTo(
	        0x20, [&] { return LOOP_ASSERTION(call->getState() == linphone::Call::State::StreamsRunning); }, 2s)
	    .hard_assert_passed();

	// Verify that address masquerading was correctly applied.
	BC_ASSERT_CPP_EQUAL(hostAfterRequest, serverIPAddress);
	BC_ASSERT_CPP_EQUAL(hostAfterResponse, serverIPAddress);
	hostAfterRequest = hostAfterResponse = "unexpected"s; // Reset.

	// Video re-INVITE (wait for ICE re-INVITE to complete).
	const auto& enableVideo = call->getCore()->createCallParams(call);
	enableVideo->enableVideo(true);
	call->update(enableVideo);
	asserter.iterateUpTo(
	            0x20, [&] { return LOOP_ASSERTION(call->getState() == linphone::Call::State::Updating); }, 2s)
	    .hard_assert_passed();
	asserter
	    .iterateUpTo(
	        0x20, [&] { return LOOP_ASSERTION(call->getState() == linphone::Call::State::StreamsRunning); }, 2s)
	    .hard_assert_passed();

	// Verify that address masquerading was correctly applied.
	BC_ASSERT_CPP_EQUAL(hostAfterRequest, serverIPAddress);
	BC_ASSERT_CPP_EQUAL(hostAfterResponse, serverIPAddress);

	BC_ASSERT(recipient.endCurrentCall(inviter));
}

void early_media_video_sendrecv_takeover() {
	Server server(CONFIG);
	server.start();
	ClientBuilder builder{server.getAgent()};
	builder.setTransport(linphone::TransportType::Tcp);
	const auto doorBell =
	    builder.setVideoReceive(OnOff::Off).setVideoSend(OnOff::On).build("sip:door-bell@sip.example.org");
	const auto appUri = "sip:app@sip.example.org";
	const auto app = builder.setVideoReceive(OnOff::On).setVideoSend(OnOff::Off).build(appUri);
	const auto appExtension = builder
	                              // Make sure all RTCP traffic received by the door bell must come from the app
	                              .setRtcpSend(OnOff::Off)
	                              .build(appUri);
	CoreAssert asserter(doorBell, appExtension, app, server);
	const auto callBuilder = doorBell.callBuilder();
	callBuilder.setVideo(OnOff::On).setEarlyMediaSending(OnOff::On);

	auto doorCall = callBuilder.call(appUri);
	BC_HARD_ASSERT(doorCall.has_value());
	BC_HARD_ASSERT_TRUE(appExtension.hasReceivedCallFrom(doorBell, asserter));
	auto appExtCall = appExtension.getCurrentCall();
	BC_HARD_ASSERT(appExtCall.has_value());
	appExtCall->acceptEarlyMedia();

	// Video is received by the app extension
	asserter
	    .iterateUpTo(0x10,
	                 [&doorCall, &appExtCall, &appExtReceivedVideo = appExtCall->videoFrameDecoded()] {
		                 FAIL_IF(doorCall->getState() != linphone::Call::State::OutgoingEarlyMedia);
		                 FAIL_IF(appExtCall->getState() != linphone::Call::State::IncomingEarlyMedia);
		                 FAIL_IF(!appExtReceivedVideo);
		                 return ASSERTION_PASSED();
	                 })
	    .assert_passed();
	BC_ASSERT_CPP_EQUAL(appExtCall->getVideoRtpStats()->sent_rtcp_packets, 0);
	BC_ASSERT_CPP_EQUAL(doorCall->getVideoRtpStats()->recv_rtcp_packets, 0);

	/**
	 * Test that a second 183 Session Progress takes the SendRecv stream from the app extension
	 */

	BC_HARD_ASSERT_TRUE(app.hasReceivedCallFrom(doorBell, asserter));
	const auto appCall = app.getCurrentCall().value();
	appCall.acceptEarlyMedia();

	// The doorbell should receive the RTCP stream from the app
	asserter
	    .iterateUpTo(0x10,
	                 [&appReceivedVideo = appExtCall->videoFrameDecoded(), &appCall, &doorCall] {
		                 FAIL_IF(appCall.getVideoRtpStats()->sent_rtcp_packets == 0);
		                 FAIL_IF(!appReceivedVideo);
		                 FAIL_IF(doorCall->getVideoRtpStats()->recv_rtcp_packets == 0);
		                 return ASSERTION_PASSED();
	                 })
	    .assert_passed();
	BC_ASSERT_CPP_EQUAL(appExtCall->getVideoRtpStats()->sent_rtcp_packets, 0);
}

/*
 * A call is established between a caller and a callee. The caller has one device, the callee has two devices.
 * Test that when called devices accept the call with early media one after the other, the video received from the
 * caller comes from the last device that accepted the call.
 *
 * This feature is developed for a very specific use case: https://bugs.linphone.org/view.php?id=11339#c53679
 */
void early_media_bidirectional_video() {
	Server server(CONFIG);
	server.start();
	ClientBuilder builder{server.getAgent()};
	builder.setTransport(linphone::TransportType::Tcp).setVideoReceive(OnOff::On).setVideoSend(OnOff::On);
	const auto caller = builder.build("sip:caller@sip.example.org");
	const auto callee = "sip:callee@sip.example.org";
	const auto calleePhone = builder.build(callee + ";device=phone"s);
	const auto calleeLaptop = builder.build(callee + ";device=laptop"s);
	CoreAssert asserter(caller, calleePhone, calleeLaptop, server);
	const auto callBuilder = caller.callBuilder();
	callBuilder.setVideo(OnOff::On).setEarlyMediaSending(OnOff::On);

	auto callerCall = callBuilder.call(callee);
	BC_HARD_ASSERT(callerCall.has_value());
	BC_HARD_ASSERT_TRUE(calleePhone.hasReceivedCallFrom(caller, asserter));
	BC_HARD_ASSERT_TRUE(calleeLaptop.hasReceivedCallFrom(caller, asserter));
	auto calleePhoneCall = calleePhone.getCurrentCall();
	BC_HARD_ASSERT(calleePhoneCall.has_value());
	auto calleeLaptopCall = calleeLaptop.getCurrentCall();
	BC_HARD_ASSERT(calleeLaptopCall.has_value());
	calleePhoneCall->acceptEarlyMedia();
	calleePhoneCall->setStaticPictureFps(15.0f);

	// Check that only the laptop is unable to decode the video, as it has not yet accepted the call with early media.
	asserter
	    .iterateUpTo(
	        0x20,
	        [&callerReceivedVideo = callerCall->videoFrameDecoded(),
	         &calleePhoneReceivedVideo = calleePhoneCall->videoFrameDecoded(),
	         &calleeLaptopReceivedVideo = calleeLaptopCall->videoFrameDecoded(), &callerCall, &calleePhoneCall,
	         &calleeLaptopCall] {
		        FAIL_IF(!callerReceivedVideo);
		        FAIL_IF(!calleePhoneReceivedVideo);
		        FAIL_IF(calleeLaptopReceivedVideo);
		        FAIL_IF(callerCall->getRtpSession()->rcv.ssrc != calleePhoneCall->getRtpSession()->snd.ssrc);
		        FAIL_IF(callerCall->getRtpSession()->rcv.ssrc == calleeLaptopCall->getRtpSession()->snd.ssrc);
		        return ASSERTION_PASSED();
	        },
	        3s)
	    .assert_passed();

	// But as soon as another device sends a 183 (here: the laptop), it takes over receive capability from the media
	// relay and starts sending packets with a different SSRC than that of the first device.
	calleeLaptopCall->acceptEarlyMedia();
	calleeLaptopCall->setStaticPictureFps(15.0f);

	// Check the source of the traffic received by the caller now comes from the second device (laptop). This is done by
	// verifying that the SSRC received by the caller now matches the SSRC from the laptop.
	asserter
	    .iterateUpTo(
	        0x20,
	        [&callerCall, &calleePhoneCall, &calleeLaptopCall] {
		        FAIL_IF(callerCall->getRtpSession()->rcv.ssrc == calleePhoneCall->getRtpSession()->snd.ssrc);
		        FAIL_IF(callerCall->getRtpSession()->rcv.ssrc != calleeLaptopCall->getRtpSession()->snd.ssrc);
		        return ASSERTION_PASSED();
	        },
	        2s)
	    .assert_passed();

	// Make sure all participants are now receiving video (need to wait a few seconds).
	asserter
	    .iterateUpTo(
	        0x20,
	        [&callerReceivedVideo = callerCall->videoFrameDecoded(),
	         &calleePhoneReceivedVideo = calleePhoneCall->videoFrameDecoded(),
	         &calleeLaptopReceivedVideo = calleeLaptopCall->videoFrameDecoded()] {
		        FAIL_IF(!callerReceivedVideo);
		        FAIL_IF(!calleePhoneReceivedVideo);
		        FAIL_IF(!calleeLaptopReceivedVideo);
		        return ASSERTION_PASSED();
	        },
	        3s)
	    .assert_passed();
}

/**
 * Test that module::MediaRelay updates the IP masqueraded in the SDP response on IP family change from the remote
 * client (example: when a client undergoes a network change).
 */
void updateIpFamilyOnReInvite() {
	constexpr auto getRtpRemoteAddress = [](const optional<ClientCall>& call) {
		auto remoteAddress = string(64, '\0');
		auto& gs = call->getMetaRtpTransport().session->rtp.gs;
		bctbx_sockaddr_to_printable_ip_address(reinterpret_cast<sockaddr*>(&gs.rem_addr), gs.rem_addrlen,
		                                       remoteAddress.data(), remoteAddress.size());
		return remoteAddress;
	};
	auto hooks = InjectedHooks{
	    .injectAfterModule = "GarbageIn",
	    .onRequest =
	        [&](unique_ptr<RequestSipEvent>&& request) {
		        // Detect reINVITE.
		        const auto* sip = request->getSip();
		        if (sip->sip_request->rq_method != sip_method_invite || sip->sip_cseq->cs_seq <= 20)
			        return std::move(request);

		        // Tweak address in SDP to simulate a network change.
		        auto* sipPayload = sip->sip_payload;
		        auto tweakedPayload = string(sipPayload->pl_data, sipPayload->pl_len);
		        string_utils::searchAndReplace(tweakedPayload, "IN IP4 127.0.0.1", "IN IP6 ::1");
		        memcpy(sipPayload->pl_data, tweakedPayload.data(), tweakedPayload.size());
		        sipPayload->pl_len = tweakedPayload.size();

		        SLOGD << "Tweaked SDP:\n" << tweakedPayload;
		        return std::move(request);
	        },
	};
	Server server(CONFIG, &hooks);
	server.start();
	ClientBuilder builder{server.getAgent()};
	builder.setTransport(linphone::TransportType::Tcp).setVideoReceive(OnOff::Off).setVideoSend(OnOff::Off);
	const auto caller = builder.build("sip:caller@sip.example.org");
	const auto callee = builder.build("sip:callee@sip.example.org");
	CoreAssert asserter(caller, callee, server);

	auto callerCall = caller.invite(callee);
	BC_HARD_ASSERT_TRUE(callee.hasReceivedCallFrom(caller, asserter));

	const auto calleeCall = callee.getCurrentCall();
	std::ignore = calleeCall->accept();

	asserter
	    .iterateUpTo(
	        5,
	        [&] {
		        FAIL_IF(callerCall->getState() != linphone::Call::State::StreamsRunning);
		        FAIL_IF(calleeCall->getState() != linphone::Call::State::StreamsRunning);
		        // Before reINVITE, the remote address is [::ffff:127.0.0.1] in callee RTP parameters.
		        FAIL_IF(!string_utils::startsWith(getRtpRemoteAddress(calleeCall), "[::ffff:127.0.0.1]"));
		        return ASSERTION_PASSED();
	        },
	        600ms)
	    .assert_passed();

	calleeCall->update([](auto&& params) { return std::move(params); });

	asserter
	    .iterateUpTo(
	        5,
	        [&] {
		        FAIL_IF(callerCall->getState() != linphone::Call::State::StreamsRunning);
		        FAIL_IF(calleeCall->getState() != linphone::Call::State::StreamsRunning);
		        // After reINVITE, the remote address is [::1] in callee RTP parameters.
		        FAIL_IF(!string_utils::startsWith(getRtpRemoteAddress(calleeCall), "[::1]"));
		        return ASSERTION_PASSED();
	        },
	        600ms)
	    .assert_passed();
}

void noSdpAlterationOnEstablishedDialog() {
	Server proxy{CONFIG};
	proxy.start();

	const auto module = dynamic_pointer_cast<MediaRelay>(proxy.getAgent()->findModuleByRole("MediaRelay"));
	BC_HARD_ASSERT(module != nullptr);

	stringstream body{};
	body << "v=0\r\n"
	     << "o=caller 3102 279 IN IP4 127.0.0.1\r\n"
	     << "s=Talk\r\n"
	     << "c=IN IP4 127.0.0.1\r\n"
	     << "t=0 0\r\n"
	     << "m=audio 7078 RTP/AVP 111 110 3 0 8 101\r\n"
	     << "a=rtpmap:111 speex/16000\r\n"
	     << "a=fmtp:111 vbr=on\r\n"
	     << "a=rtpmap:110 speex/8000\r\n"
	     << "a=fmtp:110 vbr=on\r\n"
	     << "a=rtpmap:101 telephone-event/8000\r\n"
	     << "a=fmtp:101 0-11\r\n"
	     << "m=video 8078 RTP/AVP 99 97 98\r\n"
	     << "c=IN IP4 192.168.0.18\r\n"
	     << "b=AS:380\r\n"
	     << "a=rtpmap:99 MP4V-ES/90000\r\n"
	     << "a=fmtp:99 profile-level-id=3\r\n";

	const auto expectedBody = body.str();

	stringstream request{};
	request << "INVITE sip:callee@sip.example.org SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	        << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	        << "To: <sip:callee@sip.example.org>;tag=stub-to-tag\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 22 INVITE\r\n"
	        << "Contact: <sip:caller@sip.example.org>\r\n"
	        << "Expires: 600\r\n"
	        << "Content-Type: application/sdp\r\n"
	        << "Content-Length: " << body.str().size() << "\r\n\r\n"
	        << body.str();

	auto* pri = proxy.getFirstTransport(AF_INET);
	auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, request.str()), tport_ref(pri));

	LOGD_CTX("Before") << '\n' << request.str();
	ev = module->onRequest(std::move(ev));
	LOGD_CTX("After") << '\n' << *ev->getMsgSip();

	const auto processedBody = string(ev->getSip()->sip_payload->pl_data, ev->getSip()->sip_payload->pl_len);
	BC_HARD_ASSERT(processedBody == expectedBody);
}

/**
 * A 200 OK response whose 'From' header contains no tag must not crash the MediaRelay module.
 */
void responseWithoutFromTag() {
	Server proxy{CONFIG};
	proxy.start();

	const auto module = dynamic_pointer_cast<MediaRelay>(proxy.getAgent()->findModuleByRole("MediaRelay"));
	BC_HARD_ASSERT(module != nullptr);

	stringstream body{};
	body << "v=0\r\n"
	     << "o=caller 3102 279 IN IP4 127.0.0.1\r\n"
	     << "s=Talk\r\n"
	     << "c=IN IP4 127.0.0.1\r\n"
	     << "t=0 0\r\n"
	     << "m=audio 7078 RTP/AVP 111 110 3 0 8 101\r\n"
	     << "a=rtpmap:111 speex/16000\r\n"
	     << "a=rtpmap:110 speex/8000\r\n";

	stringstream request{};
	request << "INVITE sip:callee@sip.example.org SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	        << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	        << "To: <sip:callee@sip.example.org>\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 22 INVITE\r\n"
	        << "Contact: <sip:caller@sip.example.org>\r\n"
	        << "Content-Type: application/sdp\r\n"
	        << "Content-Length: " << body.str().size() << "\r\n\r\n"
	        << body.str();

	auto* pri = proxy.getFirstTransport(AF_INET);
	auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, request.str()), tport_ref(pri));
	ev = module->onRequest(std::move(ev));
	BC_HARD_ASSERT(ev != nullptr);

	stringstream response{};
	response << "SIP/2.0 200 OK\r\n"
	         << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	         << "From: <sip:caller@sip.example.org>\r\n"
	         << "To: <sip:callee@sip.example.org>;tag=stub-to-tag\r\n"
	         << "Call-ID: stub-call-id\r\n"
	         << "CSeq: 22 INVITE\r\n"
	         << "Content-Type: application/sdp\r\n"
	         << "Content-Length: " << body.str().size() << "\r\n\r\n"
	         << body.str();

	const auto outgoingTransaction = ev->getOutgoingTransaction();
	BC_HARD_ASSERT(outgoingTransaction != nullptr);

	auto responseEvent = ResponseSipEvent(outgoingTransaction, make_shared<MsgSip>(0, response.str()), nullptr);
	module->onResponse(responseEvent);
}

/**
 * A 200 OK response whose SDP answer contains media attributes without value ('a=rtcp', 'a=candidate') must not
 * crash the MediaRelay module.
 */
void answerWithEmptyRtcpAttribute() {
	auto config = CONFIG;
	config.emplace("module::MediaRelay/force-relay-for-non-ice-targets", "true");
	Server proxy{config};
	proxy.start();

	const auto module = dynamic_pointer_cast<MediaRelay>(proxy.getAgent()->findModuleByRole("MediaRelay"));
	BC_HARD_ASSERT(module != nullptr);

	stringstream offerBody{};
	offerBody << "v=0\r\n"
	          << "o=caller 3102 279 IN IP4 127.0.0.1\r\n"
	          << "s=Talk\r\n"
	          << "c=IN IP4 127.0.0.1\r\n"
	          << "t=0 0\r\n"
	          << "a=ice-ufrag:8hHY\r\n"
	          << "a=ice-pwd:asdfghjk\r\n"
	          << "m=audio 7078 RTP/AVP 111 110 3 0 8 101\r\n"
	          << "a=rtpmap:111 speex/16000\r\n"
	          << "a=rtcp:7079\r\n"
	          << "a=candidate:1 1 UDP 2130706431 127.0.0.1 7078 typ host\r\n";

	stringstream request{};
	request << "INVITE sip:callee@sip.example.org SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	        << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	        << "To: <sip:callee@sip.example.org>\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 22 INVITE\r\n"
	        << "Contact: <sip:caller@sip.example.org>\r\n"
	        << "Content-Type: application/sdp\r\n"
	        << "Content-Length: " << offerBody.str().size() << "\r\n\r\n"
	        << offerBody.str();

	auto* pri = proxy.getFirstTransport(AF_INET);
	auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, request.str()), tport_ref(pri));
	ev = module->onRequest(std::move(ev));
	BC_HARD_ASSERT(ev != nullptr);

	stringstream answerBody{};
	answerBody << "v=0\r\n"
	           << "o=callee 2380 519 IN IP4 127.0.0.1\r\n"
	           << "s=Talk\r\n"
	           << "c=IN IP4 127.0.0.1\r\n"
	           << "t=0 0\r\n"
	           << "a=ice-ufrag:9aBC\r\n"
	           << "a=ice-pwd:qwertyui\r\n"
	           << "m=audio 9078 RTP/AVP 111 110 3 0 8 101\r\n"
	           << "a=rtpmap:111 speex/16000\r\n"
	           << "a=candidate:1 1 UDP 2130706431 127.0.0.1 9078 typ host\r\n"
	           << "a=rtcp\r\n"
	           << "a=candidate\r\n";

	stringstream response{};
	response << "SIP/2.0 200 OK\r\n"
	         << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	         << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	         << "To: <sip:callee@sip.example.org>;tag=stub-to-tag\r\n"
	         << "Call-ID: stub-call-id\r\n"
	         << "CSeq: 22 INVITE\r\n"
	         << "Content-Type: application/sdp\r\n"
	         << "Content-Length: " << answerBody.str().size() << "\r\n\r\n"
	         << answerBody.str();

	const auto outgoingTransaction = ev->getOutgoingTransaction();
	BC_HARD_ASSERT(outgoingTransaction != nullptr);

	auto responseEvent = ResponseSipEvent(outgoingTransaction, make_shared<MsgSip>(0, response.str()), nullptr);
	module->onResponse(responseEvent);
}

/**
 * When the offer already contains an ICE candidate of type 'relay', typically obtained by the client through a TURN
 * server, the media relay must not be activated: the offer is forwarded as-is.
 */
void bypassedWhenOfferContainsRelayCandidates() {
	Server proxy{CONFIG};
	proxy.start();

	const auto module = dynamic_pointer_cast<MediaRelay>(proxy.getAgent()->findModuleByRole("MediaRelay"));
	BC_HARD_ASSERT(module != nullptr);

	stringstream offerBody{};
	offerBody << "v=0\r\n"
	          << "o=caller 3102 279 IN IP4 127.0.0.1\r\n"
	          << "s=Talk\r\n"
	          << "c=IN IP4 127.0.0.1\r\n"
	          << "t=0 0\r\n"
	          << "a=ice-ufrag:8hHY\r\n"
	          << "a=ice-pwd:asdfghjk\r\n"
	          << "m=audio 7078 RTP/AVP 111 110 3 0 8 101\r\n"
	          << "a=rtpmap:111 speex/16000\r\n"
	          << "a=rtcp:7079\r\n"
	          << "a=candidate:1 1 UDP 2130706431 127.0.0.1 7078 typ host\r\n"
	          << "a=candidate:2 1 UDP 1694498815 203.0.113.7 3478 typ relay raddr 0.0.0.0 rport 0\r\n";

	stringstream request{};
	request << "INVITE sip:callee@sip.example.org SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	        << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	        << "To: <sip:callee@sip.example.org>\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 22 INVITE\r\n"
	        << "Contact: <sip:caller@sip.example.org>\r\n"
	        << "Content-Type: application/sdp\r\n"
	        << "Content-Length: " << offerBody.str().size() << "\r\n\r\n"
	        << offerBody.str();

	auto* pri = proxy.getFirstTransport(AF_INET);
	auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, request.str()), tport_ref(pri));

	ev = module->onRequest(std::move(ev));
	BC_HARD_ASSERT(ev != nullptr);

	// The media relay has not been engaged: no transaction was created.
	BC_ASSERT(ev->getOutgoingTransaction() == nullptr);

	// The SDP offer is forwarded as-is: no relay candidate was added and the 'nortpproxy' attribute is not set.
	const auto sip = ev->getMsgSip()->getSip();
	const auto sdpModifier = SdpModifier::createFromSipMsg(ev->getMsgSip()->getHome(), sip, "nortpproxy");
	BC_HARD_ASSERT(sdpModifier != nullptr);
	if (sdpModifier == nullptr) return;
	BC_ASSERT_TRUE(sdpModifier->hasIceRelayCandidates());
	BC_ASSERT(!sdpModifier->hasAttribute("nortpproxy"));
}

/**
 * An INVITE request whose 'Route' header field contains an opaque-scheme URI, such as 'tel:', must not crash the
 * MediaRelay module. The URI of such a 'Route' entry has a null url_host, which MediaRelay used to dereference when
 * guessing the network interface to use for the media relay.
 */
void requestWithOpaqueSchemeRoute() {
	Server proxy{CONFIG};
	proxy.start();

	const auto module = dynamic_pointer_cast<MediaRelay>(proxy.getAgent()->findModuleByRole("MediaRelay"));
	BC_HARD_ASSERT(module != nullptr);

	stringstream body{};
	body << "v=0\r\n"
		 << "o=caller 3102 279 IN IP4 127.0.0.1\r\n"
		 << "s=Talk\r\n"
		 << "c=IN IP4 127.0.0.1\r\n"
		 << "t=0 0\r\n"
		 << "m=audio 7078 RTP/AVP 0 8\r\n"
		 << "a=rtpmap:0 PCMU/8000\r\n"
		 << "a=rtpmap:8 PCMA/8000\r\n";

	// The 'Route' URI is not a SIP URI: its url_host is null.
	stringstream request{};
	request << "INVITE sip:callee@sip.example.org SIP/2.0\r\n"
			<< "Route: <tel:+33123456789>\r\n"
			<< "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
			<< "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
			<< "To: <sip:callee@sip.example.org>\r\n"
			<< "Call-ID: stub-call-id\r\n"
			<< "CSeq: 22 INVITE\r\n"
			<< "Contact: <sip:caller@sip.example.org>\r\n"
			<< "Content-Type: application/sdp\r\n"
			<< "Content-Length: " << body.str().size() << "\r\n\r\n"
			<< body.str();

	auto* pri = proxy.getFirstTransport(AF_INET);
	auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, request.str()), tport_ref(pri));

	ev = module->onRequest(std::move(ev));
	BC_HARD_ASSERT(ev != nullptr);
}

/*
 * The public hostname of the proxy does not resolve, but the transport can bind thanks to a numeric 'maddr'.
 * The 'rtp-bind-address' is left at its default (wildcard addresses).
 * The server must refuse to start because force-public-ip-for-sdp-masquerading is set.
 */
void serverDoesNotStartIfPublicAddressIsUnresolvable() {
	Server server({
		{"global/transports", "sip:pbx.test:0;maddr=127.0.0.1"},
		{"module::MediaRelay/enabled", "true"},
		{"module::MediaRelay/force-public-ip-for-sdp-masquerading", "true"},
	});

	BC_ASSERT_THROWN(server.start(), BadConfiguration);
}

/**
 * Some legacy SIP phones only take into account the session-level 'c=' line and ignore the media-level ('m=' specific)
 * ones. When the media relay masquerades the first media stream, it must therefore also update the session-level
 * 'c=' line with the relay address of this first stream.
 *
 * This test checks the non-ICE masquerading path (masqueradeInOffer/masqueradeInAnswer), in a case where the first
 * media stream has its own media-level 'c=' line: the session-level 'c=' line used to be left untouched.
 */
void sessionLevelCLineMasqueradedWithFirstMediaStream() {
	using namespace sofiasip;
	Server proxy{CONFIG};
	proxy.start();

	const auto module = dynamic_pointer_cast<MediaRelay>(proxy.getAgent()->findModuleByRole("MediaRelay"));
	BC_HARD_ASSERT(module != nullptr);

	// The first media stream (audio) has its own 'c=' line, different from the session-level one.
	stringstream offerBody{};
	offerBody << "v=0\r\n"
	          << "o=caller 3102 279 IN IP4 127.0.0.1\r\n"
	          << "s=Talk\r\n"
	          << "c=IN IP4 10.11.12.13\r\n"
	          << "t=0 0\r\n"
	          << "m=audio 7078 RTP/AVP 8 101\r\n"
	          << "c=IN IP4 192.168.0.18\r\n"
	          << "a=rtpmap:8 PCMA/8000\r\n"
	          << "a=rtpmap:101 telephone-event/8000\r\n"
	          << "m=video 8078 RTP/AVP 99\r\n"
	          << "c=IN IP4 192.168.0.20\r\n"
	          << "a=rtpmap:99 MP4V-ES/90000\r\n";

	stringstream request{};
	request << "INVITE sip:callee@sip.example.org SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	        << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	        << "To: <sip:callee@sip.example.org>\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 20 INVITE\r\n"
	        << "Contact: <sip:caller@sip.example.org>\r\n"
	        << "Content-Type: application/sdp\r\n"
	        << "Content-Length: " << offerBody.str().size() << "\r\n\r\n"
	        << offerBody.str();

	auto* pri = proxy.getFirstTransport(AF_INET);
	auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, request.str()), tport_ref(pri));
	ev = module->onRequest(std::move(ev));
	BC_HARD_ASSERT(ev != nullptr);

	// Check the masqueraded offer: the session-level 'c=' line must carry the relay address of the audio stream.
	const auto checkSessionLevelCLine = [](const sip_t* sip) {
		const auto* payload = sip->sip_payload;
		BC_HARD_ASSERT(payload != nullptr);
		const auto parser = SdpParser::parse({payload->pl_data, payload->pl_len});
		auto& session = EXPECT_VARIANT(reference_wrapper<SdpSession>).in(parser->session()).get();
		auto audio = session.medias().begin();
		BC_HARD_ASSERT_CPP_EQUAL((*audio).typeName(), "audio");
		auto audioConnections = (*audio).connections();
		const auto audioCLine = string((*audioConnections.begin()).address());
		const auto sessionCLine = string(session.connection().address());
		// The session-level 'c=' line must have been updated with the relay address of the first media stream.
		BC_ASSERT_CPP_EQUAL(sessionCLine, audioCLine);
		return sessionCLine;
	};
	const auto offerSessionCLine = checkSessionLevelCLine(ev->getSip());
	BC_ASSERT(offerSessionCLine != "10.11.12.13"); // the original session-level address must be gone

	// Now check the answer (200 OK) path: the answer's first media stream also has its own 'c=' line.
	stringstream answerBody{};
	answerBody << "v=0\r\n"
	           << "o=callee 2380 519 IN IP4 127.0.0.1\r\n"
	           << "s=Talk\r\n"
	           << "c=IN IP4 10.21.22.23\r\n"
	           << "t=0 0\r\n"
	           << "m=audio 9078 RTP/AVP 8 101\r\n"
	           << "c=IN IP4 192.168.0.19\r\n"
	           << "a=rtpmap:8 PCMA/8000\r\n"
	           << "a=rtpmap:101 telephone-event/8000\r\n"
	           << "m=video 9080 RTP/AVP 99\r\n"
	           << "c=IN IP4 192.168.0.21\r\n"
	           << "a=rtpmap:99 MP4V-ES/90000\r\n";

	stringstream response{};
	response << "SIP/2.0 200 OK\r\n"
	         << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	         << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	         << "To: <sip:callee@sip.example.org>;tag=stub-to-tag\r\n"
	         << "Call-ID: stub-call-id\r\n"
	         << "CSeq: 20 INVITE\r\n"
	         << "Content-Type: application/sdp\r\n"
	         << "Content-Length: " << answerBody.str().size() << "\r\n\r\n"
	         << answerBody.str();

	const auto outgoingTransaction = ev->getOutgoingTransaction();
	BC_HARD_ASSERT(outgoingTransaction != nullptr);

	auto responseEvent = ResponseSipEvent(outgoingTransaction, make_shared<MsgSip>(0, response.str()), nullptr);
	module->onResponse(responseEvent);

	const auto answerSessionCLine = checkSessionLevelCLine(responseEvent.getMsgSip()->getSip());
	BC_ASSERT(answerSessionCLine != "10.21.22.23"); // the original session-level address must be gone
}

/**
 * Same as above, but for an ICE offer masqueraded through 'force-relay-for-non-ice-targets' (addIceCandidateInOffer):
 * the session-level 'c=' line must be updated with the relay address of the first media stream.
 */
void sessionLevelCLineMasqueradedWithIceOffer() {
	using namespace sofiasip;
	Server proxy{CONFIG};
	proxy.start();

	const auto module = dynamic_pointer_cast<MediaRelay>(proxy.getAgent()->findModuleByRole("MediaRelay"));
	BC_HARD_ASSERT(module != nullptr);

	stringstream offerBody{};
	offerBody << "v=0\r\n"
	          << "o=caller 3102 279 IN IP4 127.0.0.1\r\n"
	          << "s=Talk\r\n"
	          << "c=IN IP4 10.11.12.13\r\n"
	          << "t=0 0\r\n"
	          << "a=ice-ufrag:8hHY\r\n"
	          << "a=ice-pwd:asdfghjklm\r\n"
	          << "m=audio 7078 RTP/AVP 8 101\r\n"
	          << "c=IN IP4 192.168.0.18\r\n"
	          << "a=rtpmap:8 PCMA/8000\r\n"
	          << "a=rtpmap:101 telephone-event/8000\r\n"
	          << "a=candidate:1 1 UDP 2130706431 192.168.0.18 7078 typ host\r\n";

	stringstream request{};
	request << "INVITE sip:callee@sip.example.org SIP/2.0\r\n"
	        << "Via: SIP/2.0/TCP 127.0.0.1:"s + proxy.getFirstPort() + ";branch=z9hG4bKQFeeH7Syv10rD\r\n"
	        << "From: <sip:caller@sip.example.org>;tag=stub-from-tag\r\n"
	        << "To: <sip:callee@sip.example.org>\r\n"
	        << "Call-ID: stub-call-id\r\n"
	        << "CSeq: 20 INVITE\r\n"
	        << "Contact: <sip:caller@sip.example.org>\r\n"
	        << "Content-Type: application/sdp\r\n"
	        << "Content-Length: " << offerBody.str().size() << "\r\n\r\n"
	        << offerBody.str();

	auto* pri = proxy.getFirstTransport(AF_INET);
	auto ev = make_unique<RequestSipEvent>(proxy.getAgent(), make_shared<MsgSip>(0, request.str()), tport_ref(pri));
	ev = module->onRequest(std::move(ev));
	BC_HARD_ASSERT(ev != nullptr);

	const auto* payload = ev->getSip()->sip_payload;
	BC_HARD_ASSERT(payload != nullptr);
	const auto parser = SdpParser::parse({payload->pl_data, payload->pl_len});
	auto& session = EXPECT_VARIANT(reference_wrapper<SdpSession>).in(parser->session()).get();
	auto audio = session.medias().begin();
	BC_HARD_ASSERT_CPP_EQUAL((*audio).typeName(), "audio");
	auto audioConnections = (*audio).connections();
	const auto audioCLine = string((*audioConnections.begin()).address());
	const auto sessionCLine = string(session.connection().address());
	// The session-level 'c=' line must have been updated with the relay address of the first media stream.
	BC_ASSERT_CPP_EQUAL(sessionCLine, audioCLine);
	BC_ASSERT(sessionCLine != "10.11.12.13"); // the original session-level address must be gone
	// Sanity check: the relay must have added its own ICE candidate.
	bool relayCandidateFound = false;
	for (const auto& attribute : (*audio).attributes().find("candidate")) {
		if (attribute.value().find("typ relay") != string_view::npos) relayCandidateFound = true;
	}
	BC_ASSERT(relayCandidateFound);
}

TestSuite _{
    "MediaRelay",
    {
        CLASSY_TEST(ice_candidates_in_response_only),
        CLASSY_TEST(ice_candidates_are_not_erased_in_a_valid_context),
        CLASSY_TEST(relay_candidates_should_not_be_added_to_ice_reinvites),
        CLASSY_TEST(address_masquerading_in_sdp_with_call_update),
        CLASSY_TEST(early_media_video_sendrecv_takeover),
        CLASSY_TEST(early_media_bidirectional_video),
        CLASSY_TEST(updateIpFamilyOnReInvite),
        CLASSY_TEST(serverDoesNotStartIfInvalidRtpPortRange),
        CLASSY_TEST(checkPossibleRtpPorts),
        CLASSY_TEST(noSdpAlterationOnEstablishedDialog),
        CLASSY_TEST(responseWithoutFromTag),
        CLASSY_TEST(answerWithEmptyRtcpAttribute),
        CLASSY_TEST(bypassedWhenOfferContainsRelayCandidates),
        CLASSY_TEST(requestWithOpaqueSchemeRoute),
        CLASSY_TEST(serverDoesNotStartIfPublicAddressIsUnresolvable),
        CLASSY_TEST(sessionLevelCLineMasqueradedWithFirstMediaStream),
        CLASSY_TEST(sessionLevelCLineMasqueradedWithIceOffer),
    },
    SuiteDuration::Medium,
};

} // namespace
} // namespace flexisip::tester
