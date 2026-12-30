// Copyright 2026 The Camouwolf Authors.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef COMPONENTS_PASSWORD_MANAGER_CORE_BROWSER_PASSWORD_STORE_CAMOUWOLF_HTTP_PASSWORD_STORE_BACKEND_H_
#define COMPONENTS_PASSWORD_MANAGER_CORE_BROWSER_PASSWORD_STORE_CAMOUWOLF_HTTP_PASSWORD_STORE_BACKEND_H_

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "base/memory/weak_ptr.h"
#include "base/sequence_checker.h"
#include "components/password_manager/core/browser/password_store/password_store_backend.h"

namespace base {
class Thread;
}  // namespace base

namespace password_manager {

// Configuration read from LITESAIL_CRED_API_URL and LITESAIL_CRED_TOKEN.
struct HttpCredentialApiConfig {
  HttpCredentialApiConfig();
  HttpCredentialApiConfig(const HttpCredentialApiConfig&);
  HttpCredentialApiConfig(HttpCredentialApiConfig&&);
  HttpCredentialApiConfig& operator=(const HttpCredentialApiConfig&);
  HttpCredentialApiConfig& operator=(HttpCredentialApiConfig&&);
  ~HttpCredentialApiConfig();

  std::string base_url;
  std::string token;
};

// Returns a validated config when LITESAIL_CRED_API_URL is set to an http/https
// URL, or std::nullopt to keep Chromium's default LoginDatabase backend.
std::optional<HttpCredentialApiConfig> ReadHttpCredentialApiConfigFromEnv();

// PasswordStoreBackend that delegates credential CRUD over direct (proxy-
// bypassed) HTTP to an external credential API while keeping Chromium's native
// PasswordAutofillAgent, autofill execution, and Save/Update UI intact.
class CamouwolfHttpPasswordStoreBackend : public PasswordStoreBackend {
 public:
  explicit CamouwolfHttpPasswordStoreBackend(HttpCredentialApiConfig config);
  CamouwolfHttpPasswordStoreBackend(const CamouwolfHttpPasswordStoreBackend&) =
      delete;
  CamouwolfHttpPasswordStoreBackend& operator=(
      const CamouwolfHttpPasswordStoreBackend&) = delete;
  ~CamouwolfHttpPasswordStoreBackend() override;

  // PasswordStoreBackend:
  void InitBackend(RemoteChangesReceived remote_form_changes_received,
                   base::RepeatingClosure sync_enabled_or_disabled_cb,
                   base::OnceCallback<void(bool)> completion) override;
  void Shutdown(base::OnceClosure shutdown_completed) override;
  ActionableError GetError() override;
  void GetAllLoginsAsync(BackendLoginsOrErrorReply callback) override;
  void GetAllLoginsWithAffiliationAndBrandingAsync(
      BackendLoginsOrErrorReply callback) override;
  void GetAutofillableLoginsAsync(BackendLoginsOrErrorReply callback) override;
  void FillMatchingLoginsAsync(
      BackendLoginsOrErrorReply callback,
      bool include_psl,
      const std::vector<PasswordFormDigest>& forms) override;
  void GetGroupedMatchingLoginsAsync(
      const PasswordFormDigest& form_digest,
      BackendLoginsOrErrorReply callback) override;
  void AddLoginAsync(StoredCredential cred,
                     PasswordChangesOrErrorReply callback) override;
  void UpdateLoginAsync(StoredCredential cred,
                        PasswordChangesOrErrorReply callback) override;
  void RemoveLoginAsync(const base::Location& location,
                        StoredCredential cred,
                        PasswordChangesOrErrorReply callback) override;
  void RemoveLoginsCreatedBetweenAsync(
      const base::Location& location,
      base::Time delete_begin,
      base::Time delete_end,
      PasswordChangesOrErrorReply callback) override;
  void DisableAutoSignInForOriginsAsync(
      const base::RepeatingCallback<bool(const GURL&)>& origin_filter,
      base::OnceClosure completion) override;
  SmartBubbleStatsStore* GetSmartBubbleStatsStore() override;
  std::unique_ptr<syncer::DataTypeControllerDelegate>
  CreateSyncControllerDelegate() override;
  void OnSyncServiceInitialized(syncer::SyncService* sync_service) override;
  base::WeakPtr<PasswordStoreBackend> AsWeakPtr() override;

 private:
  class IoCore;

  void OnIoInitialized(base::OnceCallback<void(bool)> completion, bool success);

  SEQUENCE_CHECKER(sequence_checker_);

  HttpCredentialApiConfig config_;
  bool initialized_ = false;
  std::unique_ptr<base::Thread> io_thread_;
  std::unique_ptr<IoCore> io_core_;

  base::WeakPtrFactory<CamouwolfHttpPasswordStoreBackend> weak_ptr_factory_{
      this};
};

}  // namespace password_manager

#endif  // COMPONENTS_PASSWORD_MANAGER_CORE_BROWSER_PASSWORD_STORE_CAMOUWOLF_HTTP_PASSWORD_STORE_BACKEND_H_
