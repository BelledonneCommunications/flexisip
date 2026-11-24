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

#include <memory>
#include <openssl/bio.h>
#include <openssl/ssl.h>

namespace flexisip {

struct SSLCtxDeleter {
	void operator()(SSL_CTX* ssl) const {
		SSL_CTX_free(ssl);
	}
};

struct BIODeleter {
	void operator()(BIO* bio) const {
		BIO_free_all(bio);
	}
};

struct SSLDeleter {
	void operator()(SSL* ssl) const {
		SSL_free(ssl);
	}
};

struct X509Deleter {
	void operator()(X509* x509) const {
		X509_free(x509);
	}
};

using SSLCtxUniquePtr = std::unique_ptr<SSL_CTX, SSLCtxDeleter>;
using BIOUniquePtr = std::unique_ptr<BIO, BIODeleter>;
using SSLUniquePtr = std::unique_ptr<SSL, SSLDeleter>;
using X509UniquePtr = std::unique_ptr<X509, X509Deleter>;

} // namespace flexisip