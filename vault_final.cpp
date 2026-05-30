// vault.cpp – Защищённое хранилище паролей с самоуничтожением и перезагрузкой ПК
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <cstring>
#include <sstream>          // для ostringstream / istringstream

#ifdef _WIN32
#include <windows.h>
#include <winreg.h>
#include <io.h>
#pragma comment(lib, "user32.lib")   // для ExitWindowsEx
#else
#include <sys/reboot.h>    // === НОВОЕ: для reboot()
#include <unistd.h>        // sync()
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#endif

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <sodium.h>          // для Argon2id
#include <sys/mman.h>        // mlock
#include <sys/stat.h>        // stat
#include <filesystem>
#include <sys/types.h>
#include <signal.h>

namespace fs = std::filesystem;

// ========== Криптографические константы ==========
constexpr size_t SALT_LEN = 16;
constexpr size_t KEY_LEN = 32;   // AES-256
constexpr size_t IV_LEN = 12;   // GCM рекомендует 12 байт
constexpr size_t TAG_LEN = 16;
constexpr size_t ARGON2_OPSLIMIT = 3;    // для демонстрации; в реальности >= 3
constexpr size_t ARGON2_MEMLIMIT = 1 << 16; // 64 МБ

const std::string VAULT_FILE = "vault.enc";
const std::string COUNTER_FILE = ".attempt_counter";
const std::string INTEGRITY_KEY = "static_integrity_key_32b!"; // в реальности – уникальный ключ

// ========== Вспомогательные функции безопасности ==========

// Безопасная очистка памяти
template<typename T>
void secure_clear(T& container) {
        if (container.data() && container.size()) {
                sodium_memzero(container.data(), container.size());
        }
}

// Сравнение с постоянным временем
bool consttime_equal(const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
        return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

// Блокировка памяти, чтобы избежать сброса в swap
void lock_memory(void* addr, size_t len) {
#ifdef _WIN32
        VirtualLock(addr, len);
#else
        mlock(addr, len);
#endif
}
void unlock_memory(void* addr, size_t len) {
#ifdef _WIN32
        VirtualUnlock(addr, len);
#else
        munlock(addr, len);
#endif
}

// ========== Безопасное удаление файла ==========
void secure_wipe_and_delete(const fs::path& path) {
        std::fstream f(path, std::ios::binary | std::ios::in | std::ios::out);
        if (!f) {
                // Файл не существует или нет прав – просто удаляем
                fs::remove(path);
                return;
        }

        f.seekg(0, std::ios::end);
        size_t size = f.tellg();
        f.seekg(0, std::ios::beg);

        // Три прохода: нули, единицы, случайные байты
        std::vector<char> buf(4096);
        for (int pass = 0; pass < 3; ++pass) {
                f.seekp(0);
                if (pass == 0) std::fill(buf.begin(), buf.end(), 0x00);
                else if (pass == 1) std::fill(buf.begin(), buf.end(), 0xFF);
                else {
                        // случайные данные
                        RAND_bytes(reinterpret_cast<unsigned char*>(buf.data()), buf.size());
                }
                for (size_t offset = 0; offset < size; offset += buf.size()) {
                        size_t chunk = std::min(buf.size(), size - offset);
                        f.write(buf.data(), chunk);
                }
                f.flush();
                // Принудительная синхронизация с диском
#ifdef _WIN32
                FlushFileBuffers((HANDLE)_get_osfhandle(_fileno(stdout)));
#else
                sync();
#endif
        }
        f.close();
        fs::remove(path);
}

// ========== Работа со счётчиком попыток ==========
class AttemptCounter {
        int count_ = 0;
        std::string counter_path_;

        std::string compute_hmac(const std::string& data) {
                unsigned char result[EVP_MAX_MD_SIZE];
                unsigned int len = 0;
                HMAC(EVP_sha256(),
                        INTEGRITY_KEY.data(), INTEGRITY_KEY.size(),
                        reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                        result, &len);
                return std::string(reinterpret_cast<char*>(result), len);
        }

public:
        explicit AttemptCounter(const std::string& path) : counter_path_(path) {
                std::ifstream in(path, std::ios::binary);
                if (in) {
                        in.seekg(0, std::ios::end);
                        size_t fsize = in.tellg();
                        in.seekg(0);
                        if (fsize >= sizeof(uint32_t) + SHA256_DIGEST_LENGTH) {
                                uint32_t stored_count = 0;
                                in.read(reinterpret_cast<char*>(&stored_count), sizeof(stored_count));
                                std::string stored_hmac(SHA256_DIGEST_LENGTH, 0);
                                in.read(&stored_hmac[0], SHA256_DIGEST_LENGTH);
                                std::string data_to_check(reinterpret_cast<char*>(&stored_count), sizeof(stored_count));
                                if (consttime_equal(stored_hmac, compute_hmac(data_to_check))) {
                                        count_ = stored_count;
                                }
                        }
                }
        }

        int get() const { return count_; }

        void set(int val) {
                count_ = val;
                std::ofstream out(counter_path_, std::ios::binary | std::ios::trunc);
                uint32_t cnt = static_cast<uint32_t>(val);
                out.write(reinterpret_cast<const char*>(&cnt), sizeof(cnt));
                std::string hmac = compute_hmac(std::string(reinterpret_cast<const char*>(&cnt), sizeof(cnt)));
                out.write(hmac.data(), hmac.size());
                out.close();
        }

        void increment() { set(count_ + 1); }
        void reset() { set(0); }

        void secure_delete() {
                secure_wipe_and_delete(counter_path_);
        }
};

// ========== Основное хранилище ==========
class SecureVault {
        std::string vault_path_;
        std::string salt_;
        std::string encrypted_data_;
        std::string iv_;
        std::string tag_;

        AttemptCounter attempt_counter_;

        std::vector<unsigned char> derived_key_;
        bool unlocked_ = false;

        std::string serialize_entries(const std::vector<std::pair<std::string, std::pair<std::string, std::string>>>& entries) {
                std::ostringstream oss;
                for (const auto& entry : entries) {
                        oss << entry.first << '\0' << entry.second.first << '\0' << entry.second.second << '\0';
                }
                return oss.str();
        }

        std::vector<std::pair<std::string, std::pair<std::string, std::string>>> deserialize_entries(const std::string& data) {
                std::vector<std::pair<std::string, std::pair<std::string, std::string>>> entries;
                std::istringstream iss(data);
                std::string service, login, passw;
                while (std::getline(iss, service, '\0') &&
                        std::getline(iss, login, '\0') &&
                        std::getline(iss, passw, '\0')) {
                        entries.push_back({ service, {login, passw} });
                }
                return entries;
        }

        bool encrypt_aes_gcm(const std::string& plaintext,
                const unsigned char* key,
                std::string& out_iv,
                std::string& out_tag,
                std::string& out_cipher) {
                EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
                if (!ctx) return false;

                unsigned char iv[IV_LEN];
                if (RAND_bytes(iv, IV_LEN) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }
                out_iv.assign(reinterpret_cast<char*>(iv), IV_LEN);

                if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key, iv) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }

                std::vector<unsigned char> cipher_buf(plaintext.size() + 16);
                int out_len = 0;
                if (EVP_EncryptUpdate(ctx, cipher_buf.data(), &out_len,
                        reinterpret_cast<const unsigned char*>(plaintext.data()),
                        plaintext.size()) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }
                int total_len = out_len;

                if (EVP_EncryptFinal_ex(ctx, cipher_buf.data() + total_len, &out_len) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }
                total_len += out_len;
                out_cipher.assign(reinterpret_cast<char*>(cipher_buf.data()), total_len);

                unsigned char tag[TAG_LEN];
                if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }
                out_tag.assign(reinterpret_cast<char*>(tag), TAG_LEN);

                EVP_CIPHER_CTX_free(ctx);
                return true;
        }

        bool decrypt_aes_gcm(const std::string& cipher,
                const std::string& iv,
                const std::string& tag,
                const unsigned char* key,
                std::string& plaintext) {
                EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
                if (!ctx) return false;

                if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key,
                        reinterpret_cast<const unsigned char*>(iv.data())) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }

                std::vector<unsigned char> plain_buf(cipher.size() + 16);
                int out_len = 0;
                if (EVP_DecryptUpdate(ctx, plain_buf.data(), &out_len,
                        reinterpret_cast<const unsigned char*>(cipher.data()),
                        cipher.size()) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }
                int total_len = out_len;

                if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN,
                        const_cast<char*>(tag.data())) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }

                if (EVP_DecryptFinal_ex(ctx, plain_buf.data() + total_len, &out_len) != 1) {
                        EVP_CIPHER_CTX_free(ctx);
                        return false;
                }
                total_len += out_len;
                plaintext.assign(reinterpret_cast<char*>(plain_buf.data()), total_len);

                EVP_CIPHER_CTX_free(ctx);
                return true;
        }

        bool derive_key(const std::string& password, const std::string& salt) {
                derived_key_.resize(KEY_LEN);
                if (crypto_pwhash(derived_key_.data(), KEY_LEN,
                        password.data(), password.size(),
                        reinterpret_cast<const unsigned char*>(salt.data()),
                        ARGON2_OPSLIMIT, ARGON2_MEMLIMIT,
                        crypto_pwhash_ALG_ARGON2ID13) != 0) {
                        derived_key_.clear();
                        return false;
                }
                lock_memory(derived_key_.data(), derived_key_.size());
                return true;
        }

        void clear_key() {
                if (!derived_key_.empty()) {
                        unlock_memory(derived_key_.data(), derived_key_.size());
                        secure_clear(derived_key_);
                }
        }

        // === НОВОЕ: принудительная перезагрузка системы ===
        void perform_reboot() {
#ifdef _WIN32
                HANDLE hToken;
                TOKEN_PRIVILEGES tkp;
                if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
                        LookupPrivilegeValue(NULL, SE_SHUTDOWN_NAME, &tkp.Privileges[0].Luid);
                        tkp.PrivilegeCount = 1;
                        tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                        AdjustTokenPrivileges(hToken, FALSE, &tkp, 0, (PTOKEN_PRIVILEGES)NULL, 0);
                        CloseHandle(hToken);
                }
                ExitWindowsEx(EWX_REBOOT, SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_INSTALLATION);
#else
                sync();
                if (reboot(RB_AUTOBOOT) != 0) {
                        // Если нет прав root, пробуем через системную команду
                        system("reboot");
                }
#endif
        }

public:
        SecureVault(const std::string& vault_path)
                : vault_path_(vault_path),
                attempt_counter_(COUNTER_FILE) {
                if (is_debugger_present()) {
                        self_destruct();
                }
        }

        ~SecureVault() {
                clear_key();
        }

        bool is_debugger_present() {
#ifdef _WIN32
                return IsDebuggerPresent();
#else
                if (ptrace(PTRACE_TRACEME, 0, 1, 0) == -1) return true;
                ptrace(PTRACE_DETACH, 0, 1, 0);
                return false;
#endif
        }

        bool create(const std::string& master_password,
                const std::vector<std::pair<std::string, std::pair<std::string, std::string>>>& initial_entries = {}) {
                unsigned char salt_buf[SALT_LEN];
                if (RAND_bytes(salt_buf, SALT_LEN) != 1) return false;
                salt_.assign(reinterpret_cast<char*>(salt_buf), SALT_LEN);

                if (!derive_key(master_password, salt_)) return false;

                std::string plaintext = serialize_entries(initial_entries);
                if (!encrypt_aes_gcm(plaintext, derived_key_.data(), iv_, tag_, encrypted_data_)) {
                        clear_key();
                        return false;
                }

                std::ofstream out(vault_path_, std::ios::binary);
                if (!out) return false;
                out.write(salt_.data(), salt_.size());
                out.write(iv_.data(), iv_.size());
                out.write(tag_.data(), tag_.size());
                out.write(encrypted_data_.data(), encrypted_data_.size());
                out.close();

                attempt_counter_.reset();
                unlocked_ = true;
                return true;
        }

        bool load() {
                std::ifstream in(vault_path_, std::ios::binary);
                if (!in) return false;

                in.seekg(0, std::ios::end);
                size_t fsize = in.tellg();
                in.seekg(0);

                if (fsize < SALT_LEN + IV_LEN + TAG_LEN) return false;

                salt_.resize(SALT_LEN);
                iv_.resize(IV_LEN);
                tag_.resize(TAG_LEN);
                in.read(&salt_[0], SALT_LEN);
                in.read(&iv_[0], IV_LEN);
                in.read(&tag_[0], TAG_LEN);

                size_t data_size = fsize - (SALT_LEN + IV_LEN + TAG_LEN);
                encrypted_data_.resize(data_size);
                in.read(&encrypted_data_[0], data_size);
                return in.good();
        }

        bool authenticate(const std::string& password) {
                if (attempt_counter_.get() >= 2) {
                        self_destruct();
                        return false;
                }

                if (!derive_key(password, salt_)) {
                        record_failed_attempt();
                        return false;
                }

                std::string plaintext;
                if (!decrypt_aes_gcm(encrypted_data_, iv_, tag_, derived_key_.data(), plaintext)) {
                        clear_key();
                        record_failed_attempt();
                        return false;
                }

                attempt_counter_.reset();
                unlocked_ = true;
                return true;
        }

        void record_failed_attempt() {
                attempt_counter_.increment();
                if (attempt_counter_.get() >= 2) {
                        self_destruct();
                }
        }

        bool add_entry(const std::string& service, const std::string& login, const std::string& password) {
                if (!unlocked_) return false;
                auto entries = get_all_entries();
                entries.push_back({ service, {login, password} });
                return save_entries(entries);
        }

        std::pair<std::string, std::string> get_entry(const std::string& service) {
                if (!unlocked_) return {};
                auto entries = get_all_entries();
                for (auto& [srv, cred] : entries) {
                        if (srv == service) return cred;
                }
                return {};
        }

        void self_destruct() {
                clear_key();
                attempt_counter_.secure_delete();
                secure_wipe_and_delete(vault_path_);
                self_delete();

                // === НОВОЕ: перезагрузка после удаления ===
                perform_reboot();

                // Если перезагрузка не удалась (нет прав) – завершаем процесс
                exit(0);
        }

private:
        std::vector<std::pair<std::string, std::pair<std::string, std::string>>> get_all_entries() {
                std::string plain;
                if (!decrypt_aes_gcm(encrypted_data_, iv_, tag_, derived_key_.data(), plain))
                        return {};
                return deserialize_entries(plain);
        }

        bool save_entries(const std::vector<std::pair<std::string, std::pair<std::string, std::string>>>& entries) {
                std::string plain = serialize_entries(entries);
                if (!encrypt_aes_gcm(plain, derived_key_.data(), iv_, tag_, encrypted_data_))
                        return false;

                std::ofstream out(vault_path_, std::ios::binary | std::ios::trunc);
                if (!out) return false;
                out.write(salt_.data(), salt_.size());
                out.write(iv_.data(), iv_.size());
                out.write(tag_.data(), tag_.size());
                out.write(encrypted_data_.data(), encrypted_data_.size());
                return out.good();
        }

        void self_delete() {
#ifdef _WIN32
                std::string bat = "@echo off\ntimeout /t 1 /nobreak >nul\ndel /f /q \"" + get_current_exe_path() + "\"\n";
                std::ofstream("_del.bat", std::ios::trunc) << bat;
                ShellExecuteA(nullptr, "open", "_del.bat", nullptr, nullptr, SW_HIDE);
#else
                std::string sh = "#!/bin/sh\nsleep 1\nrm -f \"" + get_current_exe_path() + "\"\nrm -f \"" + COUNTER_FILE + "\"\nrm -f \"$0\"\n";
                std::ofstream("_del.sh", std::ios::trunc) << sh;
                chmod("_del.sh", 0700);
                if (fork() == 0) {
                        execl("/bin/sh", "sh", "_del.sh", nullptr);
                        _exit(0);
                }
#endif
        }

        std::string get_current_exe_path() {
#ifdef _WIN32
                char buf[MAX_PATH];
                GetModuleFileNameA(nullptr, buf, MAX_PATH);
                return buf;
#else
                char buf[PATH_MAX];
                ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
                if (len != -1) buf[len] = '\0';
                else return "unknown";
                return buf;
#endif
        }
};

// ========== Тестирование и использование ==========
int main() {
        if (sodium_init() < 0) {
                std::cerr << "Libsodium init failed" << std::endl;
                return 1;
        }

        SecureVault vault("vault.enc");

        std::cout << "1 - Создать новое хранилище\n2 - Открыть существующее\nВыбор: ";
        int choice;
        std::cin >> choice;
        std::cin.ignore();

        if (choice == 1) {
                std::string master;
                std::cout << "Задайте мастер-пароль: ";
                std::getline(std::cin, master);
                if (!vault.create(master)) {
                        std::cerr << "Ошибка создания хранилища\n";
                        return 1;
                }
                std::cout << "Хранилище создано.\n";
        }
        else if (choice == 2) {
                if (!vault.load()) {
                        std::cerr << "Файл хранилища не найден или повреждён\n";
                        return 1;
                }
        }
        else return 0;

        std::string master;
        std::cout << "Введите мастер-пароль: ";
        std::getline(std::cin, master);

        if (!vault.authenticate(master)) {
                std::cerr << "Неверный пароль. Попыток осталось: " << (2 - /* уже учтено */ 0) << std::endl;
                return 1;
        }

        std::cout << "Доступ разрешён.\n";
        // ... работа с записями (добавление/просмотр) ...
        // Для теста самоуничтожения можно дважды неверно ввести пароль при следующем запуске

        return 0;
}