// Copyright 2026 The Camouwolf Authors.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "components/password_manager/core/browser/password_store/camouwolf_http_password_store_backend.h"

#include <algorithm>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <tuple>
#include <utility>

#include "base/environment.h"
#include "base/functional/bind.h"
#include "base/functional/callback.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/location.h"
#include "base/logging.h"
#include "base/memory/scoped_refptr.h"
#include "base/strings/escape.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/string_view_util.h"
#include "base/strings/stringprintf.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/bind_post_task.h"
#include "base/task/sequenced_task_runner.h"
#include "base/task/single_thread_task_runner.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/threading/thread.h"
#include "base/time/time.h"
#include "base/timer/timer.h"
#include "base/types/expected.h"
#include "base/values.h"
#include "components/affiliations/core/browser/match_type.h"
#include "components/password_manager/core/browser/password_form.h"
#include "components/password_manager/core/browser/password_store/password_form_converters.h"
#include "components/password_manager/core/browser/password_store/psl_matching_helper.h"
#include "components/sync/base/data_type.h"
#include "components/sync/engine/data_type_activation_response.h"
#include "components/sync/model/data_type_controller_delegate.h"
#include "components/sync/model/type_entities_count.h"
#include "net/base/elements_upload_data_stream.h"
#include "net/base/io_buffer.h"
#include "net/base/load_flags.h"
#include "net/base/net_errors.h"
#include "net/base/network_handle.h"
#include "net/base/request_priority.h"
#include "net/base/upload_bytes_element_reader.h"
#include "net/http/http_request_headers.h"
#include "net/proxy_resolution/configured_proxy_resolution_service.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "net/url_request/redirect_info.h"
#include "net/url_request/url_request.h"
#include "net/url_request/url_request_context.h"
#include "net/url_request/url_request_context_builder.h"
#include "url/gurl.h"
#include "url/origin.h"

namespace password_manager {

namespace {

constexpr char kApiUrlEnvVar[] = "LITESAIL_CRED_API_URL";
constexpr char kApiTokenEnvVar[] = "LITESAIL_CRED_TOKEN";
constexpr int kReadBufferSize = 32 * 1024;
constexpr size_t kMaxResponseBytes = 16 * 1024 * 1024;
constexpr base::TimeDelta kRequestTimeout = base::Seconds(10);

constexpr net::NetworkTrafficAnnotationTag kTrafficAnnotation =
    net::DefineNetworkTrafficAnnotation("camouwolf_http_password_store", R"(
      semantics {
        sender: "Camouwolf HTTP Password Store Bridge"
        description:
          "Reads, creates, updates, and deletes saved credentials against a "
          "user-configured HTTP credential API endpoint when "
          "LITESAIL_CRED_API_URL is set."
        trigger:
          "Browser password autofill lookup, save, update, or removal."
        data:
          "Credential origin, signon_realm, action_url, form element names, "
          "username, password, timestamps, and bearer token."
        destination: LOCAL
        internal {
          contacts {
            email: "dev@camouwolf.invalid"
          }
        }
      }
      policy {
        cookies_allowed: NO
        setting:
          "Disabled by default. Activated only when LITESAIL_CRED_API_URL is "
          "set in the browser process environment."
        policy_exception_justification:
          "Explicit opt-in via environment variable for external credential "
          "store integration."
      })");

struct HttpResponse {
  int net_error = net::OK;
  int status_code = 0;
  std::string body;

  bool IsHttpSuccess() const {
    return net_error == net::OK && status_code >= 200 && status_code < 300;
  }
};

using HttpCallback = base::OnceCallback<void(HttpResponse)>;

using ExactKey = std::tuple<std::string,
                            std::string,
                            std::u16string,
                            std::u16string,
                            std::u16string>;
using RealmUserKey = std::pair<std::string, std::u16string>;

PasswordStoreBackendError MakeBackendError() {
  return PasswordStoreBackendError(
      PasswordStoreBackendErrorType::kUncategorized);
}

std::string NormalizeSignonRealm(std::string realm, const GURL& origin) {
  base::TrimWhitespaceASCII(realm, base::TRIM_ALL, &realm);
  if (realm.empty() && origin.is_valid()) {
    return origin.DeprecatedGetOriginAsURL().spec();
  }
  GURL realm_url(realm);
  if (realm_url.is_valid() && realm_url.SchemeIsHTTPOrHTTPS()) {
    const std::string canonical_origin =
        realm_url.DeprecatedGetOriginAsURL().spec();
    if (realm + "/" == canonical_origin) {
      return canonical_origin;
    }
  }
  return realm;
}

std::string ReadJsonFieldString(const base::DictValue& dict,
                                std::string_view key) {
  const std::string* value = dict.FindString(key);
  return value ? *value : std::string();
}

std::string ExtractRemoteId(const base::DictValue& dict) {
  const base::Value* value = dict.Find("id");
  if (!value) {
    return std::string();
  }
  if (value->is_string()) {
    return value->GetString();
  }
  if (value->is_int()) {
    return base::NumberToString(value->GetInt());
  }
  if (value->is_double()) {
    const double number = value->GetDouble();
    const int64_t truncated = static_cast<int64_t>(number);
    if (static_cast<double>(truncated) == number) {
      return base::NumberToString(truncated);
    }
  }
  return std::string();
}

std::string FormatIso8601Utc(base::Time time) {
  if (time.is_null()) {
    return std::string();
  }
  base::Time::Exploded exploded;
  time.UTCExplode(&exploded);
  return base::StringPrintf("%04d-%02d-%02dT%02d:%02d:%02dZ", exploded.year,
                            exploded.month, exploded.day_of_month,
                            exploded.hour, exploded.minute, exploded.second);
}

base::Time ParseTimestamp(const base::Value* value) {
  if (!value) {
    return base::Time();
  }
  if (value->is_string()) {
    base::Time parsed;
    if (base::Time::FromUTCString(value->GetString().c_str(), &parsed)) {
      return parsed;
    }
    return base::Time();
  }
  if (value->is_int()) {
    const double number = static_cast<double>(value->GetInt());
    if (number >= 1e12) {
      return base::Time::FromMillisecondsSinceUnixEpoch(number);
    }
    return base::Time::FromSecondsSinceUnixEpoch(number);
  }
  if (value->is_double()) {
    const double number = value->GetDouble();
    if (number >= 1e12) {
      return base::Time::FromMillisecondsSinceUnixEpoch(number);
    }
    return base::Time::FromSecondsSinceUnixEpoch(number);
  }
  return base::Time();
}

ExactKey MakeExactKey(const StoredCredential& cred) {
  return std::make_tuple(NormalizeSignonRealm(cred.signon_realm, cred.url),
                         cred.url.spec(), cred.username_element,
                         cred.username_value, cred.password_element);
}

RealmUserKey MakeRealmUserKey(const StoredCredential& cred) {
  return std::make_pair(NormalizeSignonRealm(cred.signon_realm, cred.url),
                        cred.username_value);
}

std::optional<std::pair<std::string, StoredCredential>>
ParseCredentialDict(const base::DictValue& dict) {
  StoredCredential cred;
  std::string origin_str = ReadJsonFieldString(dict, "origin");
  std::string realm_str = ReadJsonFieldString(dict, "signon_realm");
  if (!origin_str.empty()) {
    cred.url = GURL(origin_str);
  } else if (!realm_str.empty()) {
    cred.url = GURL(realm_str);
  }
  cred.signon_realm = NormalizeSignonRealm(std::move(realm_str), cred.url);
  if (cred.signon_realm.empty()) {
    return std::nullopt;
  }
  if (!cred.url.is_valid()) {
    cred.url = GURL(cred.signon_realm);
  }

  std::string action_str = ReadJsonFieldString(dict, "action_url");
  if (!action_str.empty()) {
    cred.action = GURL(action_str);
  }
  cred.username_element =
      base::UTF8ToUTF16(ReadJsonFieldString(dict, "username_element"));
  cred.username_value =
      base::UTF8ToUTF16(ReadJsonFieldString(dict, "username"));
  cred.password_element =
      base::UTF8ToUTF16(ReadJsonFieldString(dict, "password_element"));
  cred.password_value =
      PasswordString(base::UTF8ToUTF16(ReadJsonFieldString(dict, "password")));

  const base::Time created_at = ParseTimestamp(dict.Find("created_at"));
  const base::Time updated_at = ParseTimestamp(dict.Find("updated_at"));
  cred.date_created = created_at;
  cred.date_password_modified = updated_at.is_null() ? created_at : updated_at;
  cred.date_last_used = updated_at.is_null() ? created_at : updated_at;

  // Defaults required for Chromium's native form matching and UI bubbles.
  cred.scheme = PasswordForm::Scheme::kHtml;
  cred.type = PasswordForm::Type::kFormSubmission;
  cred.in_store = PasswordForm::Store::kProfileStore;
  cred.blocked_by_user = false;

  return std::make_pair(ExtractRemoteId(dict), std::move(cred));
}

std::optional<std::vector<std::pair<std::string, StoredCredential>>>
ParseCredentialListResponse(const std::string& body) {
  std::optional<base::Value> parsed =
      base::JSONReader::Read(body, base::JSON_PARSE_RFC);
  if (!parsed.has_value()) {
    return std::nullopt;
  }
  const base::ListValue* items = nullptr;
  if (parsed->is_dict()) {
    items = parsed->GetDict().FindList("items");
  } else if (parsed->is_list()) {
    items = &parsed->GetList();
  }
  if (!items) {
    return std::nullopt;
  }
  std::vector<std::pair<std::string, StoredCredential>> out;
  out.reserve(items->size());
  for (const base::Value& entry : *items) {
    if (!entry.is_dict()) {
      continue;
    }
    if (auto item = ParseCredentialDict(entry.GetDict())) {
      out.push_back(std::move(*item));
    }
  }
  return out;
}

std::optional<std::pair<std::string, StoredCredential>>
ParseCredentialItemResponse(const std::string& body) {
  std::optional<base::Value> parsed =
      base::JSONReader::Read(body, base::JSON_PARSE_RFC);
  if (!parsed.has_value() || !parsed->is_dict()) {
    return std::nullopt;
  }
  const base::DictValue& root = parsed->GetDict();
  if (const base::DictValue* item = root.FindDict("item")) {
    return ParseCredentialDict(*item);
  }
  if (root.Find("id") || root.Find("origin") || root.Find("username")) {
    return ParseCredentialDict(root);
  }
  return std::nullopt;
}

std::optional<std::string> SerializeCredential(
    const StoredCredential& cred,
    const std::string& remote_id) {
  base::DictValue dict;
  if (!remote_id.empty()) {
    dict.Set("id", remote_id);
  }
  const std::string origin =
      cred.url.is_valid() ? cred.url.spec() : cred.signon_realm;
  const std::string signon_realm =
      NormalizeSignonRealm(cred.signon_realm, cred.url);
  dict.Set("origin", origin);
  dict.Set("signon_realm", signon_realm);
  dict.Set("action_url", cred.action.is_valid() ? cred.action.spec() : "");
  dict.Set("username_element", base::UTF16ToUTF8(cred.username_element));
  dict.Set("username", base::UTF16ToUTF8(cred.username_value));
  dict.Set("password_element", base::UTF16ToUTF8(cred.password_element));
  dict.Set("password", base::UTF16ToUTF8(cred.password_value.value()));
  const base::Time now = base::Time::Now();
  dict.Set("created_at",
           FormatIso8601Utc(cred.date_created.is_null() ? now
                                                        : cred.date_created));
  const base::Time updated = cred.date_password_modified.is_null()
                                 ? cred.date_last_used
                                 : cred.date_password_modified;
  dict.Set("updated_at", FormatIso8601Utc(updated.is_null() ? now : updated));
  return base::WriteJson(dict);
}

bool DeleteResponseIndicatesFailure(const std::string& body) {
  if (body.empty()) {
    return false;
  }
  std::optional<base::Value> parsed =
      base::JSONReader::Read(body, base::JSON_PARSE_RFC);
  if (!parsed.has_value() || !parsed->is_dict()) {
    return false;
  }
  const std::optional<bool> ok = parsed->GetDict().FindBool("ok");
  return ok.has_value() && !*ok;
}

// No-op sync delegate mirroring PasswordDataTypeControllerDelegateAndroid so
// PasswordDataTypeController never receives a null delegate.
class NoOpPasswordSyncControllerDelegate
    : public syncer::DataTypeControllerDelegate {
 public:
  NoOpPasswordSyncControllerDelegate();
  NoOpPasswordSyncControllerDelegate(
      const NoOpPasswordSyncControllerDelegate&) = delete;
  NoOpPasswordSyncControllerDelegate& operator=(
      const NoOpPasswordSyncControllerDelegate&) = delete;
  ~NoOpPasswordSyncControllerDelegate() override;

  // syncer::DataTypeControllerDelegate:
  void OnSyncStarting(const syncer::DataTypeActivationRequest& request,
                      StartCallback callback) override;
  void OnSyncStopping(syncer::SyncStopMetadataFate metadata_fate) override;
  void GetAllNodesForDebugging(AllNodesCallback callback) override;
  void GetUnsyncedDataCount(base::OnceCallback<void(size_t)> callback) override;
  void GetTypeEntitiesCountForDebugging(
      base::OnceCallback<void(const syncer::TypeEntitiesCount&)> callback)
      const override;
  void RecordMemoryUsageAndCountsHistograms() override;
  void ClearMetadataIfStopped() override;
  void ReportBridgeErrorForTest() override;
};

NoOpPasswordSyncControllerDelegate::NoOpPasswordSyncControllerDelegate() =
    default;
NoOpPasswordSyncControllerDelegate::~NoOpPasswordSyncControllerDelegate() =
    default;

void NoOpPasswordSyncControllerDelegate::OnSyncStarting(
    const syncer::DataTypeActivationRequest& request,
    StartCallback callback) {
  auto activation_response =
      std::make_unique<syncer::DataTypeActivationResponse>();
  activation_response->skip_engine_connection = true;
  std::move(callback).Run(std::move(activation_response));
}

void NoOpPasswordSyncControllerDelegate::OnSyncStopping(
    syncer::SyncStopMetadataFate metadata_fate) {}

void NoOpPasswordSyncControllerDelegate::GetAllNodesForDebugging(
    AllNodesCallback callback) {
  std::move(callback).Run(base::ListValue());
}

void NoOpPasswordSyncControllerDelegate::GetUnsyncedDataCount(
    base::OnceCallback<void(size_t)> callback) {
  std::move(callback).Run(0u);
}

void NoOpPasswordSyncControllerDelegate::GetTypeEntitiesCountForDebugging(
    base::OnceCallback<void(const syncer::TypeEntitiesCount&)> callback) const {
  std::move(callback).Run(syncer::TypeEntitiesCount(syncer::PASSWORDS));
}

void NoOpPasswordSyncControllerDelegate::RecordMemoryUsageAndCountsHistograms() {
}

void NoOpPasswordSyncControllerDelegate::ClearMetadataIfStopped() {}

void NoOpPasswordSyncControllerDelegate::ReportBridgeErrorForTest() {}

}  // namespace

HttpCredentialApiConfig::HttpCredentialApiConfig() = default;
HttpCredentialApiConfig::HttpCredentialApiConfig(
    const HttpCredentialApiConfig&) = default;
HttpCredentialApiConfig::HttpCredentialApiConfig(HttpCredentialApiConfig&&) =
    default;
HttpCredentialApiConfig& HttpCredentialApiConfig::operator=(
    const HttpCredentialApiConfig&) = default;
HttpCredentialApiConfig& HttpCredentialApiConfig::operator=(
    HttpCredentialApiConfig&&) = default;
HttpCredentialApiConfig::~HttpCredentialApiConfig() = default;

std::optional<HttpCredentialApiConfig> ReadHttpCredentialApiConfigFromEnv() {
  std::unique_ptr<base::Environment> env = base::Environment::Create();
  std::optional<std::string> raw_url = env->GetVar(kApiUrlEnvVar);
  if (!raw_url.has_value()) {
    return std::nullopt;
  }
  std::string url_str;
  base::TrimWhitespaceASCII(*raw_url, base::TRIM_ALL, &url_str);
  while (!url_str.empty() && url_str.back() == '/') {
    url_str.pop_back();
  }
  if (url_str.empty()) {
    return std::nullopt;
  }
  GURL parsed(url_str);
  if (!parsed.is_valid() || !parsed.SchemeIsHTTPOrHTTPS()) {
    LOG(ERROR) << kApiUrlEnvVar << " is not a valid http/https URL: " << url_str;
    return std::nullopt;
  }

  HttpCredentialApiConfig config;
  config.base_url = std::move(url_str);
  if (std::optional<std::string> raw_token = env->GetVar(kApiTokenEnvVar)) {
    base::TrimWhitespaceASCII(*raw_token, base::TRIM_ALL, &config.token);
  }
  if (config.token.empty()) {
    LOG(WARNING) << kApiTokenEnvVar
                 << " is unset or empty; requests will omit Authorization.";
  }
  return config;
}

class CamouwolfHttpPasswordStoreBackend::IoCore
    : public net::URLRequest::Delegate {
 public:
  explicit IoCore(HttpCredentialApiConfig config);
  IoCore(const IoCore&) = delete;
  IoCore& operator=(const IoCore&) = delete;
  ~IoCore() override;

  bool InitializeOnIoThread();
  static void ShutdownAndDestroy(std::unique_ptr<IoCore> core);

  void EnqueueGetAllLogins(bool autofillable_only,
                           BackendLoginsOrErrorReply reply);
  void EnqueueFillMatchingLogins(std::vector<PasswordFormDigest> forms,
                                 bool include_psl,
                                 bool assign_match_type,
                                 BackendLoginsOrErrorReply reply);
  void EnqueueAddLogin(StoredCredential cred,
                       PasswordChangesOrErrorReply reply);
  void EnqueueUpdateLogin(StoredCredential cred,
                          PasswordChangesOrErrorReply reply);
  void EnqueueRemoveLogin(StoredCredential cred,
                          PasswordChangesOrErrorReply reply);
  void EnqueueRemoveLoginsCreatedBetween(base::Time delete_begin,
                                         base::Time delete_end,
                                         PasswordChangesOrErrorReply reply);
  void EnqueueNoOp(base::OnceClosure completion);

 private:
  void ShutdownOnIoThread();

  void EnqueueOp(base::OnceClosure op);
  void RunNextOp();
  void FinishCurrentOp();

  void SendHttpRequest(const std::string& method,
                       const GURL& url,
                       const std::optional<std::string>& json_body,
                       HttpCallback callback);
  void ReadResponseBody();
  void OnRequestTimeout();
  void CompleteActiveHttpRequest(int net_error, int status_code);

  // net::URLRequest::Delegate:
  void OnReceivedRedirect(net::URLRequest* request,
                          const net::RedirectInfo& redirect_info,
                          bool* defer_redirect) override;
  void OnResponseStarted(net::URLRequest* request, int net_error) override;
  void OnReadCompleted(net::URLRequest* request, int bytes_read) override;

  GURL BuildCredentialsUrl(const std::string& remote_id = std::string()) const;
  GURL BuildQueryUrl(const PasswordFormDigest& digest) const;

  int RegisterRemoteId(const std::string& remote_id,
                       const StoredCredential& cred);
  void EvictRemoteId(const std::string& remote_id);
  std::optional<std::string> LookupCachedRemoteId(
      const StoredCredential& cred) const;
  void CacheParsedCredentials(
      const std::vector<std::pair<std::string, StoredCredential>>& items);

  void StartGetAllLogins(bool autofillable_only,
                         BackendLoginsOrErrorReply reply);
  void OnGetAllLoginsResponse(bool autofillable_only,
                              BackendLoginsOrErrorReply reply,
                              HttpResponse response);

  void StartFillMatchingLogins(std::vector<PasswordFormDigest> forms,
                               bool include_psl,
                               bool assign_match_type,
                               BackendLoginsOrErrorReply reply);
  void FetchNextMatchingDigest(std::vector<PasswordFormDigest> forms,
                               size_t index,
                               bool include_psl,
                               bool assign_match_type,
                               std::vector<StoredCredential> accumulated,
                               std::set<std::string> seen_ids,
                               std::set<ExactKey> seen_keys,
                               BackendLoginsOrErrorReply reply);
  void OnMatchingDigestResponse(std::vector<PasswordFormDigest> forms,
                                size_t index,
                                bool include_psl,
                                bool assign_match_type,
                                std::vector<StoredCredential> accumulated,
                                std::set<std::string> seen_ids,
                                std::set<ExactKey> seen_keys,
                                BackendLoginsOrErrorReply reply,
                                HttpResponse response);

  void StartAddLogin(StoredCredential cred, PasswordChangesOrErrorReply reply);
  void SendCreateLogin(StoredCredential cred,
                       PasswordStoreChange::Type change_type,
                       PasswordChangesOrErrorReply reply);
  void OnCreateLoginResponse(StoredCredential submitted,
                             PasswordStoreChange::Type change_type,
                             PasswordChangesOrErrorReply reply,
                             HttpResponse response);

  void StartUpdateLogin(StoredCredential cred,
                        PasswordChangesOrErrorReply reply);
  void OnLookupForUpdateResponse(StoredCredential cred,
                                 PasswordChangesOrErrorReply reply,
                                 HttpResponse response);
  void SendUpdateLogin(StoredCredential cred,
                       std::string remote_id,
                       PasswordChangesOrErrorReply reply);
  void OnUpdateLoginResponse(StoredCredential submitted,
                             std::string remote_id,
                             PasswordChangesOrErrorReply reply,
                             HttpResponse response);

  void StartRemoveLogin(StoredCredential cred,
                        PasswordChangesOrErrorReply reply);
  void OnLookupForRemoveResponse(StoredCredential cred,
                                 PasswordChangesOrErrorReply reply,
                                 HttpResponse response);
  void SendRemoveLogin(StoredCredential cred,
                       std::string remote_id,
                       PasswordChangesOrErrorReply reply);
  void OnRemoveLoginResponse(StoredCredential cred,
                             std::string remote_id,
                             PasswordChangesOrErrorReply reply,
                             HttpResponse response);

  void StartRemoveLoginsCreatedBetween(base::Time delete_begin,
                                       base::Time delete_end,
                                       PasswordChangesOrErrorReply reply);
  void OnListForRangeDeleteResponse(base::Time delete_begin,
                                    base::Time delete_end,
                                    PasswordChangesOrErrorReply reply,
                                    HttpResponse response);
  void DeleteNextInRange(
      std::vector<std::pair<std::string, StoredCredential>> targets,
      size_t index,
      PasswordStoreChangeList changes,
      PasswordChangesOrErrorReply reply);
  void OnDeleteInRangeResponse(
      std::vector<std::pair<std::string, StoredCredential>> targets,
      size_t index,
      PasswordStoreChangeList changes,
      std::string remote_id,
      PasswordChangesOrErrorReply reply,
      HttpResponse response);

  HttpCredentialApiConfig config_;
  std::unique_ptr<net::URLRequestContext> url_request_context_;

  std::unique_ptr<net::URLRequest> active_request_;
  scoped_refptr<net::IOBufferWithSize> read_buffer_;
  base::OneShotTimer request_timer_;
  std::string response_body_;
  int http_status_code_ = 0;
  HttpCallback http_callback_;

  std::deque<base::OnceClosure> op_queue_;
  bool op_in_flight_ = false;
  bool shutting_down_ = false;

  int next_primary_key_ = 1;
  std::map<std::string, int> remote_id_to_pk_;
  std::map<int, std::string> pk_to_remote_id_;
  std::map<ExactKey, std::string> exact_key_to_remote_id_;
  std::map<RealmUserKey, std::string> realm_user_key_to_remote_id_;

  // Session-only blocklist entries kept locally instead of posting empty
  // credentials to the HTTP backend.
  std::vector<StoredCredential> blocklisted_credentials_;
};

CamouwolfHttpPasswordStoreBackend::IoCore::IoCore(
    HttpCredentialApiConfig config)
    : config_(std::move(config)) {}

CamouwolfHttpPasswordStoreBackend::IoCore::~IoCore() = default;

bool CamouwolfHttpPasswordStoreBackend::IoCore::InitializeOnIoThread() {
  net::URLRequestContextBuilder builder;
  builder.DisableHttpCache();
  builder.set_proxy_resolution_service(
      net::ConfiguredProxyResolutionService::CreateDirect());
  builder.set_user_agent("Camouwolf-CredBridge");
  builder.set_accept_language("en-US");
  builder.SetSpdyAndQuicEnabled(false, false);
  url_request_context_ = builder.Build();
  return url_request_context_ != nullptr;
}

// static
void CamouwolfHttpPasswordStoreBackend::IoCore::ShutdownAndDestroy(
    std::unique_ptr<IoCore> core) {
  if (!core) {
    return;
  }
  core->ShutdownOnIoThread();
  core.reset();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::ShutdownOnIoThread() {
  shutting_down_ = true;
  request_timer_.Stop();
  op_queue_.clear();
  http_callback_.Reset();
  // Destroy any in-flight URLRequest before tearing down URLRequestContext to
  // satisfy AssertNoURLRequests().
  active_request_.reset();
  read_buffer_.reset();
  response_body_.clear();
  url_request_context_.reset();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EnqueueOp(
    base::OnceClosure op) {
  if (shutting_down_) {
    return;
  }
  op_queue_.push_back(std::move(op));
  RunNextOp();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::RunNextOp() {
  if (shutting_down_ || op_in_flight_ || op_queue_.empty()) {
    return;
  }
  op_in_flight_ = true;
  base::OnceClosure op = std::move(op_queue_.front());
  op_queue_.pop_front();
  std::move(op).Run();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::FinishCurrentOp() {
  op_in_flight_ = false;
  if (!shutting_down_) {
    RunNextOp();
  }
}

void CamouwolfHttpPasswordStoreBackend::IoCore::SendHttpRequest(
    const std::string& method,
    const GURL& url,
    const std::optional<std::string>& json_body,
    HttpCallback callback) {
  if (shutting_down_ || !url_request_context_ || !url.is_valid()) {
    std::move(callback).Run(HttpResponse{net::ERR_FAILED, 0, {}});
    return;
  }
  http_callback_ = std::move(callback);
  response_body_.clear();
  http_status_code_ = 0;

  active_request_ = url_request_context_->CreateRequest(
      url, net::DEFAULT_PRIORITY, this, kTrafficAnnotation,
      net::handles::kInvalidNetworkHandle);
  active_request_->set_method(method);
  active_request_->set_disallow_credentials();
  active_request_->SetLoadFlags(net::LOAD_BYPASS_PROXY |
                                net::LOAD_DISABLE_CACHE |
                                net::LOAD_DO_NOT_SAVE_COOKIES);
  active_request_->SetExtraRequestHeaderByName(net::HttpRequestHeaders::kAccept,
                                               "application/json",
                                               /*overwrite=*/true);
  if (!config_.token.empty()) {
    active_request_->SetExtraRequestHeaderByName(
        net::HttpRequestHeaders::kAuthorization, "Bearer " + config_.token,
        /*overwrite=*/true);
  }
  if (json_body.has_value()) {
    active_request_->SetExtraRequestHeaderByName(
        net::HttpRequestHeaders::kContentType,
        "application/json; charset=utf-8", /*overwrite=*/true);
    active_request_->set_upload(net::ElementsUploadDataStream::CreateWithReader(
        net::UploadOwnedBytesElementReader::CreateWithString(*json_body)));
  }

  request_timer_.Start(FROM_HERE, kRequestTimeout,
                       base::BindOnce(&IoCore::OnRequestTimeout,
                                      base::Unretained(this)));
  active_request_->Start();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::ReadResponseBody() {
  while (active_request_ && read_buffer_) {
    int bytes_read =
        active_request_->Read(read_buffer_.get(), read_buffer_->size());
    if (bytes_read == net::ERR_IO_PENDING) {
      return;
    }
    if (bytes_read < 0) {
      CompleteActiveHttpRequest(bytes_read, http_status_code_);
      return;
    }
    if (bytes_read == 0) {
      CompleteActiveHttpRequest(net::OK, http_status_code_);
      return;
    }
    const size_t count = static_cast<size_t>(bytes_read);
    if (response_body_.size() + count > kMaxResponseBytes) {
      CompleteActiveHttpRequest(net::ERR_FILE_TOO_BIG, http_status_code_);
      return;
    }
    response_body_.append(base::as_string_view(read_buffer_->first(count)));
  }
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnRequestTimeout() {
  LOG(WARNING) << "Camouwolf credential API request timed out";
  CompleteActiveHttpRequest(net::ERR_TIMED_OUT, http_status_code_);
}

void CamouwolfHttpPasswordStoreBackend::IoCore::CompleteActiveHttpRequest(
    int net_error,
    int status_code) {
  request_timer_.Stop();
  // Move out before resetting so URLRequest teardown cannot re-enter this
  // completion path while active_request_ is still visible.
  std::unique_ptr<net::URLRequest> finished_request =
      std::move(active_request_);
  read_buffer_.reset();
  HttpResponse response{net_error, status_code, std::move(response_body_)};
  response_body_.clear();
  http_status_code_ = 0;
  HttpCallback callback = std::move(http_callback_);
  finished_request.reset();
  if (callback) {
    std::move(callback).Run(std::move(response));
  }
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnReceivedRedirect(
    net::URLRequest* request,
    const net::RedirectInfo& redirect_info,
    bool* defer_redirect) {
  if (request != active_request_.get()) {
    return;
  }
  const url::Origin original_origin =
      url::Origin::Create(request->original_url());
  const url::Origin next_origin = url::Origin::Create(redirect_info.new_url);
  if (!original_origin.IsSameOriginWith(next_origin)) {
    LOG(WARNING)
        << "Refusing cross-origin redirect from credential API to protect "
           "bearer token";
    CompleteActiveHttpRequest(net::ERR_UNSAFE_REDIRECT, 0);
    return;
  }
  *defer_redirect = false;
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnResponseStarted(
    net::URLRequest* request,
    int net_error) {
  if (request != active_request_.get()) {
    return;
  }
  if (net_error != net::OK) {
    CompleteActiveHttpRequest(net_error, 0);
    return;
  }
  http_status_code_ = request->GetResponseCode();
  read_buffer_ = base::MakeRefCounted<net::IOBufferWithSize>(kReadBufferSize);
  ReadResponseBody();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnReadCompleted(
    net::URLRequest* request,
    int bytes_read) {
  if (request != active_request_.get()) {
    return;
  }
  if (bytes_read < 0) {
    CompleteActiveHttpRequest(bytes_read, http_status_code_);
    return;
  }
  if (bytes_read == 0) {
    CompleteActiveHttpRequest(net::OK, http_status_code_);
    return;
  }
  const size_t count = static_cast<size_t>(bytes_read);
  if (response_body_.size() + count > kMaxResponseBytes) {
    CompleteActiveHttpRequest(net::ERR_FILE_TOO_BIG, http_status_code_);
    return;
  }
  response_body_.append(base::as_string_view(read_buffer_->first(count)));
  ReadResponseBody();
}

GURL CamouwolfHttpPasswordStoreBackend::IoCore::BuildCredentialsUrl(
    const std::string& remote_id) const {
  if (remote_id.empty()) {
    return GURL(config_.base_url + "/credentials");
  }
  return GURL(config_.base_url + "/credentials/" +
              base::EscapeAllExceptUnreserved(remote_id));
}

GURL CamouwolfHttpPasswordStoreBackend::IoCore::BuildQueryUrl(
    const PasswordFormDigest& digest) const {
  const std::string signon_realm =
      NormalizeSignonRealm(digest.signon_realm, digest.url);
  const std::string origin =
      digest.url.is_valid() ? digest.url.spec() : signon_realm;
  return GURL(config_.base_url + "/credentials?origin=" +
              base::EscapeQueryParamValue(origin, /*use_plus=*/false) +
              "&signon_realm=" +
              base::EscapeQueryParamValue(signon_realm, /*use_plus=*/false));
}

int CamouwolfHttpPasswordStoreBackend::IoCore::RegisterRemoteId(
    const std::string& remote_id,
    const StoredCredential& cred) {
  int pk = 0;
  if (!remote_id.empty()) {
    auto it = remote_id_to_pk_.find(remote_id);
    if (it != remote_id_to_pk_.end()) {
      pk = it->second;
    } else {
      pk = next_primary_key_++;
      remote_id_to_pk_[remote_id] = pk;
      pk_to_remote_id_[pk] = remote_id;
    }
    // Drop stale key mappings if a credential's username or element changed.
    std::erase_if(exact_key_to_remote_id_,
                  [&remote_id](const auto& entry) {
                    return entry.second == remote_id;
                  });
    std::erase_if(realm_user_key_to_remote_id_,
                  [&remote_id](const auto& entry) {
                    return entry.second == remote_id;
                  });
    exact_key_to_remote_id_[MakeExactKey(cred)] = remote_id;
    realm_user_key_to_remote_id_[MakeRealmUserKey(cred)] = remote_id;
  }
  return pk;
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EvictRemoteId(
    const std::string& remote_id) {
  auto pk_it = remote_id_to_pk_.find(remote_id);
  if (pk_it != remote_id_to_pk_.end()) {
    pk_to_remote_id_.erase(pk_it->second);
    remote_id_to_pk_.erase(pk_it);
  }
  std::erase_if(exact_key_to_remote_id_,
                [&remote_id](const auto& entry) {
                  return entry.second == remote_id;
                });
  std::erase_if(realm_user_key_to_remote_id_,
                [&remote_id](const auto& entry) {
                  return entry.second == remote_id;
                });
}

std::optional<std::string>
CamouwolfHttpPasswordStoreBackend::IoCore::LookupCachedRemoteId(
    const StoredCredential& cred) const {
  if (cred.primary_key.has_value()) {
    auto pk_it = pk_to_remote_id_.find(cred.primary_key->value());
    if (pk_it != pk_to_remote_id_.end()) {
      return pk_it->second;
    }
  }
  auto exact_it = exact_key_to_remote_id_.find(MakeExactKey(cred));
  if (exact_it != exact_key_to_remote_id_.end()) {
    return exact_it->second;
  }
  auto relaxed_it = realm_user_key_to_remote_id_.find(MakeRealmUserKey(cred));
  if (relaxed_it != realm_user_key_to_remote_id_.end()) {
    return relaxed_it->second;
  }
  return std::nullopt;
}

void CamouwolfHttpPasswordStoreBackend::IoCore::CacheParsedCredentials(
    const std::vector<std::pair<std::string, StoredCredential>>& items) {
  for (const auto& [remote_id, cred] : items) {
    RegisterRemoteId(remote_id, cred);
  }
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EnqueueGetAllLogins(
    bool autofillable_only,
    BackendLoginsOrErrorReply reply) {
  EnqueueOp(base::BindOnce(&IoCore::StartGetAllLogins, base::Unretained(this),
                           autofillable_only, std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::StartGetAllLogins(
    bool autofillable_only,
    BackendLoginsOrErrorReply reply) {
  SendHttpRequest(
      net::HttpRequestHeaders::kGetMethod, BuildCredentialsUrl(),
      std::nullopt,
      base::BindOnce(&IoCore::OnGetAllLoginsResponse, base::Unretained(this),
                     autofillable_only, std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnGetAllLoginsResponse(
    bool autofillable_only,
    BackendLoginsOrErrorReply reply,
    HttpResponse response) {
  if (!response.IsHttpSuccess()) {
    LOG(WARNING) << "GET /credentials failed: net_error=" << response.net_error
                 << " status=" << response.status_code;
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  auto parsed = ParseCredentialListResponse(response.body);
  if (!parsed.has_value()) {
    LOG(WARNING) << "GET /credentials returned malformed JSON";
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  std::vector<StoredCredential> results;
  results.reserve(parsed->size() +
                  (autofillable_only ? 0u : blocklisted_credentials_.size()));
  for (auto& [remote_id, cred] : *parsed) {
    int pk = RegisterRemoteId(remote_id, cred);
    if (pk > 0) {
      cred.primary_key = FormPrimaryKey(pk);
    }
    results.push_back(std::move(cred));
  }
  if (!autofillable_only) {
    for (const auto& blocked : blocklisted_credentials_) {
      results.push_back(CloneStoredCredential(blocked));
    }
  }
  std::move(reply).Run(std::move(results));
  FinishCurrentOp();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EnqueueFillMatchingLogins(
    std::vector<PasswordFormDigest> forms,
    bool include_psl,
    bool assign_match_type,
    BackendLoginsOrErrorReply reply) {
  EnqueueOp(base::BindOnce(&IoCore::StartFillMatchingLogins,
                           base::Unretained(this), std::move(forms),
                           include_psl, assign_match_type, std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::StartFillMatchingLogins(
    std::vector<PasswordFormDigest> forms,
    bool include_psl,
    bool assign_match_type,
    BackendLoginsOrErrorReply reply) {
  if (forms.empty()) {
    std::move(reply).Run(std::vector<StoredCredential>());
    FinishCurrentOp();
    return;
  }
  FetchNextMatchingDigest(std::move(forms), /*index=*/0, include_psl,
                          assign_match_type, /*accumulated=*/{},
                          /*seen_ids=*/{}, /*seen_keys=*/{}, std::move(reply));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::FetchNextMatchingDigest(
    std::vector<PasswordFormDigest> forms,
    size_t index,
    bool include_psl,
    bool assign_match_type,
    std::vector<StoredCredential> accumulated,
    std::set<std::string> seen_ids,
    std::set<ExactKey> seen_keys,
    BackendLoginsOrErrorReply reply) {
  if (index >= forms.size()) {
    std::move(reply).Run(std::move(accumulated));
    FinishCurrentOp();
    return;
  }
  const GURL query_url = BuildQueryUrl(forms[index]);
  SendHttpRequest(
      net::HttpRequestHeaders::kGetMethod, query_url, std::nullopt,
      base::BindOnce(&IoCore::OnMatchingDigestResponse, base::Unretained(this),
                     std::move(forms), index, include_psl, assign_match_type,
                     std::move(accumulated), std::move(seen_ids),
                     std::move(seen_keys), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnMatchingDigestResponse(
    std::vector<PasswordFormDigest> forms,
    size_t index,
    bool include_psl,
    bool assign_match_type,
    std::vector<StoredCredential> accumulated,
    std::set<std::string> seen_ids,
    std::set<ExactKey> seen_keys,
    BackendLoginsOrErrorReply reply,
    HttpResponse response) {
  if (!response.IsHttpSuccess()) {
    LOG(WARNING) << "GET /credentials?origin=... failed: net_error="
                 << response.net_error << " status=" << response.status_code;
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  auto parsed = ParseCredentialListResponse(response.body);
  if (!parsed.has_value()) {
    LOG(WARNING) << "GET /credentials?origin=... returned malformed JSON";
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  const PasswordFormDigest& digest = forms[index];
  for (auto& [remote_id, cred] : *parsed) {
    int pk = RegisterRemoteId(remote_id, cred);
    if (pk > 0) {
      cred.primary_key = FormPrimaryKey(pk);
    }
    MatchResult match = GetMatchResult(cred, digest);
    if (!include_psl && (match == MatchResult::PSL_MATCH ||
                         match == MatchResult::FEDERATED_PSL_MATCH)) {
      continue;
    }
    if (assign_match_type) {
      if (match == MatchResult::PSL_MATCH ||
          match == MatchResult::FEDERATED_PSL_MATCH) {
        cred.match_type = affiliations::MatchType::kPSL;
      } else {
        // Treat exact matches and server-side aliases as exact.
        cred.match_type = affiliations::MatchType::kExact;
      }
    }
    ExactKey key = MakeExactKey(cred);
    if (!remote_id.empty()) {
      if (!seen_ids.insert(remote_id).second) {
        continue;
      }
    } else if (!seen_keys.insert(key).second) {
      continue;
    }
    accumulated.push_back(std::move(cred));
  }

  for (const auto& blocked : blocklisted_credentials_) {
    MatchResult match = GetMatchResult(blocked, digest);
    if (match == MatchResult::NO_MATCH) {
      continue;
    }
    if (!include_psl && (match == MatchResult::PSL_MATCH ||
                         match == MatchResult::FEDERATED_PSL_MATCH)) {
      continue;
    }
    ExactKey key = MakeExactKey(blocked);
    if (!seen_keys.insert(key).second) {
      continue;
    }
    StoredCredential copy = CloneStoredCredential(blocked);
    if (assign_match_type) {
      copy.match_type = (match == MatchResult::PSL_MATCH ||
                         match == MatchResult::FEDERATED_PSL_MATCH)
                            ? affiliations::MatchType::kPSL
                            : affiliations::MatchType::kExact;
    }
    accumulated.push_back(std::move(copy));
  }

  FetchNextMatchingDigest(std::move(forms), index + 1, include_psl,
                          assign_match_type, std::move(accumulated),
                          std::move(seen_ids), std::move(seen_keys),
                          std::move(reply));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EnqueueAddLogin(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply) {
  EnqueueOp(base::BindOnce(&IoCore::StartAddLogin, base::Unretained(this),
                           std::move(cred), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::StartAddLogin(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply) {
  cred.in_store = PasswordForm::Store::kProfileStore;
  if (cred.blocked_by_user) {
    auto it = std::ranges::find_if(
        blocklisted_credentials_, [&cred](const StoredCredential& existing) {
          return AreStoredCredentialUniqueKeysEqual(existing, cred);
        });
    if (it != blocklisted_credentials_.end()) {
      *it = CloneStoredCredential(cred);
    } else {
      blocklisted_credentials_.push_back(CloneStoredCredential(cred));
    }
    PasswordStoreChangeList changes;
    changes.emplace_back(PasswordStoreChange::ADD, std::move(cred),
                         /*password_changed=*/false);
    std::move(reply).Run(std::move(changes));
    FinishCurrentOp();
    return;
  }
  SendCreateLogin(std::move(cred), PasswordStoreChange::ADD, std::move(reply));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::SendCreateLogin(
    StoredCredential cred,
    PasswordStoreChange::Type change_type,
    PasswordChangesOrErrorReply reply) {
  std::optional<std::string> body = SerializeCredential(cred, std::string());
  if (!body.has_value()) {
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  SendHttpRequest(
      net::HttpRequestHeaders::kPostMethod, BuildCredentialsUrl(), body,
      base::BindOnce(&IoCore::OnCreateLoginResponse, base::Unretained(this),
                     std::move(cred), change_type, std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnCreateLoginResponse(
    StoredCredential submitted,
    PasswordStoreChange::Type change_type,
    PasswordChangesOrErrorReply reply,
    HttpResponse response) {
  if (!response.IsHttpSuccess()) {
    LOG(WARNING) << "POST /credentials failed: net_error=" << response.net_error
                 << " status=" << response.status_code;
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  StoredCredential result_cred = std::move(submitted);
  if (auto parsed = ParseCredentialItemResponse(response.body)) {
    auto& [remote_id, parsed_cred] = *parsed;
    int pk = RegisterRemoteId(remote_id, parsed_cred);
    if (pk > 0) {
      parsed_cred.primary_key = FormPrimaryKey(pk);
    }
    result_cred = std::move(parsed_cred);
  }
  PasswordStoreChangeList changes;
  changes.emplace_back(change_type, std::move(result_cred),
                       /*password_changed=*/false);
  std::move(reply).Run(std::move(changes));
  FinishCurrentOp();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EnqueueUpdateLogin(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply) {
  EnqueueOp(base::BindOnce(&IoCore::StartUpdateLogin, base::Unretained(this),
                           std::move(cred), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::StartUpdateLogin(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply) {
  cred.in_store = PasswordForm::Store::kProfileStore;
  if (cred.blocked_by_user) {
    auto it = std::ranges::find_if(
        blocklisted_credentials_, [&cred](const StoredCredential& existing) {
          return AreStoredCredentialUniqueKeysEqual(existing, cred);
        });
    if (it != blocklisted_credentials_.end()) {
      *it = CloneStoredCredential(cred);
    } else {
      blocklisted_credentials_.push_back(CloneStoredCredential(cred));
    }
    PasswordStoreChangeList changes;
    changes.emplace_back(PasswordStoreChange::UPDATE, std::move(cred),
                         /*password_changed=*/false);
    std::move(reply).Run(std::move(changes));
    FinishCurrentOp();
    return;
  }
  if (std::optional<std::string> remote_id = LookupCachedRemoteId(cred)) {
    SendUpdateLogin(std::move(cred), std::move(*remote_id), std::move(reply));
    return;
  }
  PasswordFormDigest digest(cred.scheme,
                            NormalizeSignonRealm(cred.signon_realm, cred.url),
                            cred.url);
  SendHttpRequest(
      net::HttpRequestHeaders::kGetMethod, BuildQueryUrl(digest), std::nullopt,
      base::BindOnce(&IoCore::OnLookupForUpdateResponse, base::Unretained(this),
                     std::move(cred), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnLookupForUpdateResponse(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply,
    HttpResponse response) {
  if (!response.IsHttpSuccess()) {
    LOG(WARNING) << "GET /credentials lookup for update failed: net_error="
                 << response.net_error << " status=" << response.status_code;
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  auto parsed = ParseCredentialListResponse(response.body);
  if (!parsed.has_value()) {
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  CacheParsedCredentials(*parsed);
  if (std::optional<std::string> remote_id = LookupCachedRemoteId(cred)) {
    SendUpdateLogin(std::move(cred), std::move(*remote_id), std::move(reply));
    return;
  }
  SendCreateLogin(std::move(cred), PasswordStoreChange::ADD, std::move(reply));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::SendUpdateLogin(
    StoredCredential cred,
    std::string remote_id,
    PasswordChangesOrErrorReply reply) {
  std::optional<std::string> body = SerializeCredential(cred, remote_id);
  if (!body.has_value()) {
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  const GURL url = BuildCredentialsUrl(remote_id);
  SendHttpRequest(
      net::HttpRequestHeaders::kPutMethod, url, body,
      base::BindOnce(&IoCore::OnUpdateLoginResponse, base::Unretained(this),
                     std::move(cred), std::move(remote_id), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnUpdateLoginResponse(
    StoredCredential submitted,
    std::string remote_id,
    PasswordChangesOrErrorReply reply,
    HttpResponse response) {
  if (response.net_error == net::OK && response.status_code == 404) {
    EvictRemoteId(remote_id);
    SendCreateLogin(std::move(submitted), PasswordStoreChange::ADD,
                    std::move(reply));
    return;
  }
  if (!response.IsHttpSuccess()) {
    LOG(WARNING) << "PUT /credentials/" << remote_id
                 << " failed: net_error=" << response.net_error
                 << " status=" << response.status_code;
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  StoredCredential result_cred = std::move(submitted);
  if (auto parsed = ParseCredentialItemResponse(response.body)) {
    auto& [parsed_id, parsed_cred] = *parsed;
    const std::string& effective_id =
        parsed_id.empty() ? remote_id : parsed_id;
    int pk = RegisterRemoteId(effective_id, parsed_cred);
    if (pk > 0) {
      parsed_cred.primary_key = FormPrimaryKey(pk);
    }
    result_cred = std::move(parsed_cred);
  } else {
    int pk = RegisterRemoteId(remote_id, result_cred);
    if (pk > 0) {
      result_cred.primary_key = FormPrimaryKey(pk);
    }
  }
  PasswordStoreChangeList changes;
  changes.emplace_back(PasswordStoreChange::UPDATE, std::move(result_cred),
                       /*password_changed=*/true);
  std::move(reply).Run(std::move(changes));
  FinishCurrentOp();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EnqueueRemoveLogin(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply) {
  EnqueueOp(base::BindOnce(&IoCore::StartRemoveLogin, base::Unretained(this),
                           std::move(cred), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::StartRemoveLogin(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply) {
  if (cred.blocked_by_user) {
    const size_t removed = std::erase_if(
        blocklisted_credentials_, [&cred](const StoredCredential& existing) {
          return AreStoredCredentialUniqueKeysEqual(existing, cred);
        });
    PasswordStoreChangeList changes;
    if (removed > 0) {
      changes.emplace_back(PasswordStoreChange::REMOVE, std::move(cred),
                           /*password_changed=*/false);
    }
    std::move(reply).Run(std::move(changes));
    FinishCurrentOp();
    return;
  }
  if (std::optional<std::string> remote_id = LookupCachedRemoteId(cred)) {
    SendRemoveLogin(std::move(cred), std::move(*remote_id), std::move(reply));
    return;
  }
  PasswordFormDigest digest(cred.scheme,
                            NormalizeSignonRealm(cred.signon_realm, cred.url),
                            cred.url);
  SendHttpRequest(
      net::HttpRequestHeaders::kGetMethod, BuildQueryUrl(digest), std::nullopt,
      base::BindOnce(&IoCore::OnLookupForRemoveResponse, base::Unretained(this),
                     std::move(cred), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnLookupForRemoveResponse(
    StoredCredential cred,
    PasswordChangesOrErrorReply reply,
    HttpResponse response) {
  if (!response.IsHttpSuccess()) {
    LOG(WARNING) << "GET /credentials lookup for remove failed: net_error="
                 << response.net_error << " status=" << response.status_code;
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  auto parsed = ParseCredentialListResponse(response.body);
  if (!parsed.has_value()) {
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  CacheParsedCredentials(*parsed);
  if (std::optional<std::string> remote_id = LookupCachedRemoteId(cred)) {
    SendRemoveLogin(std::move(cred), std::move(*remote_id), std::move(reply));
    return;
  }
  std::move(reply).Run(PasswordStoreChangeList());
  FinishCurrentOp();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::SendRemoveLogin(
    StoredCredential cred,
    std::string remote_id,
    PasswordChangesOrErrorReply reply) {
  const GURL url = BuildCredentialsUrl(remote_id);
  SendHttpRequest(
      net::HttpRequestHeaders::kDeleteMethod, url, std::nullopt,
      base::BindOnce(&IoCore::OnRemoveLoginResponse, base::Unretained(this),
                     std::move(cred), std::move(remote_id), std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnRemoveLoginResponse(
    StoredCredential cred,
    std::string remote_id,
    PasswordChangesOrErrorReply reply,
    HttpResponse response) {
  if (response.net_error == net::OK && response.status_code == 404) {
    EvictRemoteId(remote_id);
    PasswordStoreChangeList changes;
    changes.emplace_back(PasswordStoreChange::REMOVE, std::move(cred),
                         /*password_changed=*/false);
    std::move(reply).Run(std::move(changes));
    FinishCurrentOp();
    return;
  }
  if (!response.IsHttpSuccess() ||
      DeleteResponseIndicatesFailure(response.body)) {
    LOG(WARNING) << "DELETE /credentials/" << remote_id
                 << " failed: net_error=" << response.net_error
                 << " status=" << response.status_code;
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  EvictRemoteId(remote_id);
  PasswordStoreChangeList changes;
  changes.emplace_back(PasswordStoreChange::REMOVE, std::move(cred),
                       /*password_changed=*/false);
  std::move(reply).Run(std::move(changes));
  FinishCurrentOp();
}

void CamouwolfHttpPasswordStoreBackend::IoCore::
    EnqueueRemoveLoginsCreatedBetween(base::Time delete_begin,
                                      base::Time delete_end,
                                      PasswordChangesOrErrorReply reply) {
  EnqueueOp(base::BindOnce(&IoCore::StartRemoveLoginsCreatedBetween,
                           base::Unretained(this), delete_begin, delete_end,
                           std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::StartRemoveLoginsCreatedBetween(
    base::Time delete_begin,
    base::Time delete_end,
    PasswordChangesOrErrorReply reply) {
  SendHttpRequest(net::HttpRequestHeaders::kGetMethod, BuildCredentialsUrl(),
                  std::nullopt,
                  base::BindOnce(&IoCore::OnListForRangeDeleteResponse,
                                 base::Unretained(this), delete_begin,
                                 delete_end, std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnListForRangeDeleteResponse(
    base::Time delete_begin,
    base::Time delete_end,
    PasswordChangesOrErrorReply reply,
    HttpResponse response) {
  if (!response.IsHttpSuccess()) {
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  auto parsed = ParseCredentialListResponse(response.body);
  if (!parsed.has_value()) {
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  std::vector<std::pair<std::string, StoredCredential>> targets;
  for (auto& [remote_id, cred] : *parsed) {
    if (remote_id.empty()) {
      continue;
    }
    const bool in_range =
        delete_begin <= cred.date_created &&
        (delete_end.is_null() || cred.date_created < delete_end);
    if (in_range) {
      targets.emplace_back(std::move(remote_id), std::move(cred));
    }
  }
  PasswordStoreChangeList changes;
  auto it = blocklisted_credentials_.begin();
  while (it != blocklisted_credentials_.end()) {
    const bool in_range =
        delete_begin <= it->date_created &&
        (delete_end.is_null() || it->date_created < delete_end);
    if (in_range) {
      changes.emplace_back(PasswordStoreChange::REMOVE,
                           CloneStoredCredential(*it),
                           /*password_changed=*/true);
      it = blocklisted_credentials_.erase(it);
    } else {
      ++it;
    }
  }
  DeleteNextInRange(std::move(targets), /*index=*/0, std::move(changes),
                    std::move(reply));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::DeleteNextInRange(
    std::vector<std::pair<std::string, StoredCredential>> targets,
    size_t index,
    PasswordStoreChangeList changes,
    PasswordChangesOrErrorReply reply) {
  if (index >= targets.size()) {
    std::move(reply).Run(std::move(changes));
    FinishCurrentOp();
    return;
  }
  const std::string remote_id = targets[index].first;
  SendHttpRequest(
      net::HttpRequestHeaders::kDeleteMethod, BuildCredentialsUrl(remote_id),
      std::nullopt,
      base::BindOnce(&IoCore::OnDeleteInRangeResponse, base::Unretained(this),
                     std::move(targets), index, std::move(changes), remote_id,
                     std::move(reply)));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::OnDeleteInRangeResponse(
    std::vector<std::pair<std::string, StoredCredential>> targets,
    size_t index,
    PasswordStoreChangeList changes,
    std::string remote_id,
    PasswordChangesOrErrorReply reply,
    HttpResponse response) {
  const bool not_found = response.net_error == net::OK &&
                         response.status_code == 404;
  if (!not_found && (!response.IsHttpSuccess() ||
                     DeleteResponseIndicatesFailure(response.body))) {
    std::move(reply).Run(base::unexpected(MakeBackendError()));
    FinishCurrentOp();
    return;
  }
  EvictRemoteId(remote_id);
  changes.emplace_back(PasswordStoreChange::REMOVE,
                       std::move(targets[index].second),
                       /*password_changed=*/true);
  DeleteNextInRange(std::move(targets), index + 1, std::move(changes),
                    std::move(reply));
}

void CamouwolfHttpPasswordStoreBackend::IoCore::EnqueueNoOp(
    base::OnceClosure completion) {
  EnqueueOp(base::BindOnce(
      [](IoCore* self, base::OnceClosure done) {
        if (done) {
          std::move(done).Run();
        }
        self->FinishCurrentOp();
      },
      base::Unretained(this), std::move(completion)));
}

CamouwolfHttpPasswordStoreBackend::CamouwolfHttpPasswordStoreBackend(
    HttpCredentialApiConfig config)
    : config_(std::move(config)) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
}

CamouwolfHttpPasswordStoreBackend::~CamouwolfHttpPasswordStoreBackend() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (io_thread_ && io_core_) {
    std::unique_ptr<base::Thread> thread = std::move(io_thread_);
    std::unique_ptr<IoCore> core = std::move(io_core_);
    thread->task_runner()->PostTask(
        FROM_HERE,
        base::BindOnce(&IoCore::ShutdownAndDestroy, std::move(core)));
    base::ThreadPool::PostTask(
        FROM_HERE,
        {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
         base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN},
        base::BindOnce([](std::unique_ptr<base::Thread> t) { t->Stop(); },
                       std::move(thread)));
  }
}

void CamouwolfHttpPasswordStoreBackend::InitBackend(
    RemoteChangesReceived remote_form_changes_received,
    base::RepeatingClosure sync_enabled_or_disabled_cb,
    base::OnceCallback<void(bool)> completion) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  io_thread_ = std::make_unique<base::Thread>("CamouwolfCredHttp");
  base::Thread::Options options(base::MessagePumpType::IO, 0);
  if (!io_thread_->StartWithOptions(std::move(options))) {
    LOG(ERROR) << "Failed to start CamouwolfCredHttp IO thread";
    io_thread_.reset();
    std::move(completion).Run(false);
    return;
  }
  io_core_ = std::make_unique<IoCore>(config_);
  io_thread_->task_runner()->PostTaskAndReplyWithResult(
      FROM_HERE,
      base::BindOnce(&IoCore::InitializeOnIoThread,
                     base::Unretained(io_core_.get())),
      base::BindOnce(&CamouwolfHttpPasswordStoreBackend::OnIoInitialized,
                     weak_ptr_factory_.GetWeakPtr(), std::move(completion)));
}

void CamouwolfHttpPasswordStoreBackend::OnIoInitialized(
    base::OnceCallback<void(bool)> completion,
    bool success) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  initialized_ = success;
  std::move(completion).Run(success);
}

void CamouwolfHttpPasswordStoreBackend::Shutdown(
    base::OnceClosure shutdown_completed) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  weak_ptr_factory_.InvalidateWeakPtrs();
  initialized_ = false;
  if (!io_thread_ || !io_core_) {
    io_core_.reset();
    io_thread_.reset();
    if (shutdown_completed) {
      std::move(shutdown_completed).Run();
    }
    return;
  }
  std::unique_ptr<base::Thread> thread = std::move(io_thread_);
  std::unique_ptr<IoCore> core = std::move(io_core_);
  scoped_refptr<base::SingleThreadTaskRunner> io_task_runner =
      thread->task_runner();
  io_task_runner->PostTaskAndReply(
      FROM_HERE, base::BindOnce(&IoCore::ShutdownAndDestroy, std::move(core)),
      base::BindOnce(
          [](std::unique_ptr<base::Thread> thread_to_stop,
             base::OnceClosure done) {
            base::ThreadPool::PostTaskAndReply(
                FROM_HERE,
                {base::MayBlock(), base::TaskPriority::BEST_EFFORT,
                 base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN},
                base::BindOnce(
                    [](std::unique_ptr<base::Thread> t) { t->Stop(); },
                    std::move(thread_to_stop)),
                std::move(done));
          },
          std::move(thread), std::move(shutdown_completed)));
}

ActionableError CamouwolfHttpPasswordStoreBackend::GetError() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  return initialized_ ? ActionableError::kNoError
                      : ActionableError::kInactionable;
}

void CamouwolfHttpPasswordStoreBackend::GetAllLoginsAsync(
    BackendLoginsOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueGetAllLogins,
                     base::Unretained(io_core_.get()),
                     /*autofillable_only=*/false,
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::
    GetAllLoginsWithAffiliationAndBrandingAsync(
        BackendLoginsOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  GetAllLoginsAsync(std::move(callback));
}

void CamouwolfHttpPasswordStoreBackend::GetAutofillableLoginsAsync(
    BackendLoginsOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueGetAllLogins,
                     base::Unretained(io_core_.get()),
                     /*autofillable_only=*/true,
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::FillMatchingLoginsAsync(
    BackendLoginsOrErrorReply callback,
    bool include_psl,
    const std::vector<PasswordFormDigest>& forms) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueFillMatchingLogins,
                     base::Unretained(io_core_.get()), forms, include_psl,
                     /*assign_match_type=*/false,
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::GetGroupedMatchingLoginsAsync(
    const PasswordFormDigest& form_digest,
    BackendLoginsOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  std::vector<PasswordFormDigest> forms;
  forms.push_back(form_digest);
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueFillMatchingLogins,
                     base::Unretained(io_core_.get()), std::move(forms),
                     /*include_psl=*/true,
                     /*assign_match_type=*/true,
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::AddLoginAsync(
    StoredCredential cred,
    PasswordChangesOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueAddLogin, base::Unretained(io_core_.get()),
                     std::move(cred),
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::UpdateLoginAsync(
    StoredCredential cred,
    PasswordChangesOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueUpdateLogin,
                     base::Unretained(io_core_.get()), std::move(cred),
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::RemoveLoginAsync(
    const base::Location& location,
    StoredCredential cred,
    PasswordChangesOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueRemoveLogin,
                     base::Unretained(io_core_.get()), std::move(cred),
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::RemoveLoginsCreatedBetweenAsync(
    const base::Location& location,
    base::Time delete_begin,
    base::Time delete_end,
    PasswordChangesOrErrorReply callback) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    std::move(callback).Run(base::unexpected(MakeBackendError()));
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueRemoveLoginsCreatedBetween,
                     base::Unretained(io_core_.get()), delete_begin, delete_end,
                     base::BindPostTaskToCurrentDefault(std::move(callback))));
}

void CamouwolfHttpPasswordStoreBackend::DisableAutoSignInForOriginsAsync(
    const base::RepeatingCallback<bool(const GURL&)>& origin_filter,
    base::OnceClosure completion) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  if (!io_thread_ || !io_core_) {
    if (completion) {
      std::move(completion).Run();
    }
    return;
  }
  io_thread_->task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(&IoCore::EnqueueNoOp, base::Unretained(io_core_.get()),
                     base::BindPostTaskToCurrentDefault(std::move(completion))));
}

SmartBubbleStatsStore*
CamouwolfHttpPasswordStoreBackend::GetSmartBubbleStatsStore() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  return nullptr;
}

std::unique_ptr<syncer::DataTypeControllerDelegate>
CamouwolfHttpPasswordStoreBackend::CreateSyncControllerDelegate() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  return std::make_unique<NoOpPasswordSyncControllerDelegate>();
}

void CamouwolfHttpPasswordStoreBackend::OnSyncServiceInitialized(
    syncer::SyncService* sync_service) {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
}

base::WeakPtr<PasswordStoreBackend>
CamouwolfHttpPasswordStoreBackend::AsWeakPtr() {
  DCHECK_CALLED_ON_VALID_SEQUENCE(sequence_checker_);
  return weak_ptr_factory_.GetWeakPtr();
}

}  // namespace password_manager
