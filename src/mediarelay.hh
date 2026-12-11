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

#include <ortp/rtpsession.h>

#include "flexisip/module.hh"

#include "agent.hh"
#include "callstore.hh"
#include "sdp-modifier.hh"

namespace flexisip {

class RelayedCall;
class MediaRelayServer;

class MediaRelay : public Module {
	friend std::shared_ptr<Module> ModuleInfo<MediaRelay>::create(Agent*);
	friend class MediaRelayServer;
	friend class RelayedCall;

public:
	~MediaRelay();
	void onLoad(const GenericStruct* modconf) override;
	void onUnload() override;
	std::unique_ptr<RequestSipEvent> onRequest(std::unique_ptr<RequestSipEvent>&& ev) override;
	std::unique_ptr<ResponseSipEvent> onResponse(std::unique_ptr<ResponseSipEvent>&& response) override {
		onResponse(*response);
		return std::move(response);
	}
	void onResponse(ResponseSipEvent& ev);
	void onIdle() override;

private:
	MediaRelay(Agent* ag, const ModuleInfoBase* moduleInfo);

	void createServers();
	bool processNewInvite(const std::shared_ptr<RelayedCall>& c,
	                      const std::shared_ptr<OutgoingTransaction>& transaction,
	                      const std::shared_ptr<SdpModifier>& sdpModifier,
	                      RequestSipEvent& ev);
	void processResponseWithSDP(const std::shared_ptr<RelayedCall>& c,
	                            const std::shared_ptr<OutgoingTransaction>& transaction,
	                            MsgSip& msgSip);
	void configureContext(std::shared_ptr<RelayedCall>& c);
	void generateEvenPortIndexRange();

	CallStore* mCalls;
	std::vector<int> mEvenPortOffsets;
	std::vector<std::shared_ptr<MediaRelayServer>> mServers;
	size_t mCurServer;
	std::string mSdpMangledParam;
	int mH264FilteringBandwidth;
	bool mH264DecimOnlyIfLastProxy;

	StatCounter64* mCountCalls;
	StatCounter64* mCountCallsFinished;
	int mH264Decim;
	int mMaxCalls;
	int mMinPort, mMaxPort;
	int mMaxRelayedEarlyMedia;
	time_t mInactivityPeriod;
	bool mDropTelephoneEvent;
	bool mByeOrphanDialogs;
	bool mEarlyMediaRelaySingle;
	bool mPreventLoop;
	bool mForceRelayForNonIceTargets;
	bool mUsePublicIpForSdpMasquerading = false;
	static ModuleInfo<MediaRelay> sInfo;
};

class RelaySession;
class MediaRelay;

class PollFd {
public:
	PollFd(int init_size);
	~PollFd();
	void reset();
	int addFd(int fd, unsigned int events);
	unsigned int getREvents(int index) const;
	struct pollfd* getPfd() {
		return mPfd;
	}
	int getCurIndex() const {
		return mCurIndex;
	}

private:
	struct pollfd* mPfd;
	int mCurIndex;
	int mCurSize;
};

/*
 * Utility methods for the port attribution of RTP session.
 */
class PortHelper {
public:
	PortHelper() = delete;
	PortHelper(int minPort, const std::vector<int>& evenPortOffsets);
	int getCurrentIndex() const;
	int getRandomPort(int index);

private:
	int mCurrentIndex;
	int mEvenPortCount;
	const int mMinPort;
	const std::vector<int> mEvenPortOffsets;
};

class MediaRelayServer {
	friend class RelayedCall;

public:
	MediaRelayServer(MediaRelay* module);
	~MediaRelayServer();
	std::shared_ptr<RelaySession> createSession(const std::string& frontId, const RelayTransport& frontRelayTransport);
	void update();
	Agent* getAgent();
	RtpSession* createRtpSession(const std::string& bindIp);
	void enableLoopPrevention(bool val);
	bool loopPreventionEnabled() const {
		return mModule->mPreventLoop;
	}

private:
	static constexpr std::string_view mLogPrefix{"MediaRelayServer"};

	void start();
	void run();
	static void* threadFunc(void* arg);

	Mutex mMutex;
	std::list<std::shared_ptr<RelaySession>> mSessions;
	size_t mSessionsCount; /* since std::list::size() is O(n), we use our own counter*/
	MediaRelay* mModule;
	pthread_t mThread;
	PortHelper mPortHelper;
	int mCtlPipe[2];
	bool mRunning;
	friend class RelayChannel;
};

class RelayChannel;

/**
 * The RelaySession holds context for relaying for a single media stream, RTP and RTCP included.
 * It has one front channel (the one to communicate with the party that generated the SDP offer,
 * and one or several back channels, created by each party responding to the other with eventual early-media offers.
 * Each back channel is identified with a unique transaction id.
 * The front channel is identified by its from-tag.
 * When the call is established, a single back channel remains active, the one corresponding to the party that took the
 *call.
 **/
class RelaySession : public std::enable_shared_from_this<RelaySession> {
public:
	RelaySession(MediaRelayServer* server, const std::string& frontId, const RelayTransport& frontRelayIps);
	~RelaySession();

	void fillPollFd(PollFd* pfd);
	void checkPollFd(const PollFd* pfd, time_t curtime);
	void unuse();
	int getActiveBranchesCount() const;
	int getBranchesCount() const;

	bool isUsed() const {
		return mUsed;
	}

	time_t getLastActivityTime() const {
		return mLastActivityTime;
	}

	/**
	 * Called each time an INVITE is forked
	 */
	std::shared_ptr<RelayChannel>
	createBranch(const std::string& trId, const RelayTransport& relayIps, bool hasMultipleTargets);
	void removeBranch(const std::string& trId);

	/**
	 * Called when the call is established, to remove unnecessary back channels
	 **/
	void setEstablished(const std::string& tr_id);

	std::shared_ptr<RelayChannel> getChannel(const std::string& partyId, const std::string& trId) const;

	MediaRelayServer* getRelayServer() {
		return mServer;
	}
	bool checkChannels();

private:
	void transfer(time_t current, const std::shared_ptr<RelayChannel>& org, int i);
	mutable Mutex mMutex;
	MediaRelayServer* mServer;
	time_t mLastActivityTime;
	std::string mFrontChannelId;
	std::shared_ptr<RelayChannel> mFrontChannel;
	std::map<std::string, std::shared_ptr<RelayChannel>> mPotentialBackChannels;
	std::shared_ptr<RelayChannel> mSelectedBackChannel;
	bool_t mUsed;
	std::string mLogPrefix;
};

class MediaFilter {
public:
	virtual ~MediaFilter() {};

	/// Should return false if the incoming packet must not be transfered.
	virtual bool onIncomingTransfer(uint8_t* data, size_t size, const sockaddr* addr, socklen_t addrlen) = 0;
	/// Should return false if the packet output must not be sent.
	virtual bool onOutgoingTransfer(uint8_t* data, size_t size, const sockaddr* addr, socklen_t addrlen) = 0;
};

class RelayChannel : public SdpMasqueradeContext {
public:
	enum class Dir { SendOnly, SendRecv, Inactive };
	enum class Type { Front, Back };

	RelayChannel(RelaySession* relaySession, const RelayTransport& rt, bool preventLoops, Type type);
	~RelayChannel();
	bool checkSocketsValid();
	void setRemoteAddr(const std::string& ip, int port, int rtcp_port, Dir dir);
	void setPreferredIpFamily(int ipFamily) {
		mRelayTransport.mPreferredFamily = ipFamily;
	}
	const RelayTransport& getRelayTransport() const {
		return mRelayTransport;
	}
	const std::string& getRemoteIp() const {
		return mRemoteIp;
	}
	int getRemoteRtpPort() const {
		return mRemotePort[0];
	}
	int getRemoteRtcpPort() const {
		return mRemotePort[1];
	}
	int recv(int i, uint8_t* buf, size_t size, time_t curTime);
	int send(int i, uint8_t* buf, size_t size);
	void fillPollFd(PollFd* pfd);
	bool checkPollFd(const PollFd* pfd, int i);
	void setFilter(std::shared_ptr<MediaFilter> filter);
	uint64_t getReceivedPackets(int componentIndex) const {
		return mPacketsReceived[componentIndex];
	}
	uint64_t getSentPackets(int componentIndex) const {
		return mPacketsSent[componentIndex];
	}
	void setMultipleTargets(bool val) {
		mHasMultipleTargets = val;
	}
	bool hasMultipleTargets() const {
		return mHasMultipleTargets;
	}
	void setDirection(Dir);
	Dir getDirection() const;
	const std::string& getLogPrefix() const {
		return mLogPrefix;
	}

	static const char* dirToString(Dir dir);
	static std::string typeToString(Type type);

private:
	static const int sMaxRecvErrors = 50;
	static const int sDestinationSwitchTimeout = 5; // seconds
	void initializeRtpSession(RelaySession* relaySession);
	RelayTransport mRelayTransport; // The local addresses and ports used for relaying.
	std::string mRemoteIp;
	int mRemotePort[2];
	RtpSession* mSession;
	int mSockets[2];
	struct sockaddr_storage mSockAddr[2]; /*the destination address in use*/
	socklen_t mSockAddrSize[2];
	time_t mSockAddrLastUseTime[2] = {0};
	std::shared_ptr<MediaFilter> mFilter;
	int mPfdIndex;
	int mRecvErrorCount[2];
	Dir mDir;
	Type mType;
	uint64_t mPacketsReceived[2];
	uint64_t mPacketsSent[2];
	bool mPreventLoop;
	bool mHasMultipleTargets;
	bool mDestAddrChanged;
	bool mIsOpen; /* Initially false, it is set to true when the remote address is set. It controls whether tranfer can
	                 occur. */
	std::string mLogPrefix;
};

} // namespace flexisip