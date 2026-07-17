#include <windows.h>
#include <bcrypt.h>
#include <vector>
#include <fstream>
#pragma comment(lib,"bcrypt.lib")
void hash(std::vector<BYTE>& key) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    DWORD data, hash1 = 0, newhash = 0;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&hash1, sizeof(DWORD), &data, 0);
    std::vector<BYTE> newkey(hash1);
    BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0);
    BCryptHashData(hash, (PUCHAR)key.data(), (ULONG)key.size(), 0);
    BCryptFinishHash(hash, newkey.data(), (ULONG)newkey.size(), 0);
    SecureZeroMemory(key.data(), key.size());
    key = newkey;
    SecureZeroMemory(newkey.data(), newkey.size());
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
}
void aes(std::vector<BYTE>& key, std::vector<BYTE>& data) {
    BCRYPT_ALG_HANDLE alg = NULL, alg1 = NULL;
    BCRYPT_KEY_HANDLE khoa = NULL;
    DWORD luu = 0, ket_qua = 0;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0);
    BCryptOpenAlgorithmProvider(&alg1, BCRYPT_RNG_ALGORITHM,NULL,0 );
    BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)&BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    BCryptGenerateSymmetricKey(alg, &khoa, NULL, 0, (PUCHAR)key.data(), (ULONG)key.size(), 0);
    std::vector<BYTE> uop_iv(16);
    BCryptGenRandom(alg1,(PUCHAR)uop_iv.data(),(ULONG)uop_iv.size(),0);
    BCryptEncrypt(khoa, (PUCHAR)data.data(), (ULONG)data.size(), NULL, (PUCHAR)uop_iv.data(), (ULONG)uop_iv.size(), NULL, 0, &luu, BCRYPT_BLOCK_PADDING);
    std::vector<BYTE> IV(luu);
    BCryptEncrypt(khoa, (PUCHAR)data.data(), (ULONG)data.size(), NULL, (PUCHAR)uop_iv.data(), (ULONG)uop_iv.size(), (PUCHAR)IV.data(),(ULONG)IV.size(),&ket_qua,BCRYPT_BLOCK_PADDING);
    data = std::move(IV);
    BCryptCloseAlgorithmProvider(alg, 0);
    BCryptDestroyKey(khoa);
}
void hash808(const void* seed , DWORD seedsize , std::vector<BYTE>& key) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    DWORD data = 0, hash1 = 0, newhash = 0;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL,0);
    BCryptGetProperty(alg , BCRYPT_HASH_LENGTH, (PBYTE)&hash1, sizeof(DWORD),&data ,0);
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PBYTE)&newhash, sizeof(DWORD), &data, 0);
    std::vector<BYTE> hashex(newhash);
    std::vector<BYTE> hashva(hash1);
    std::vector<BYTE> nexthash(hash1);
    BCryptCreateHash(&alg , &hash , hashex.data(),newhash,NULL,0,0 );
    BCryptHashData(hash , (PUCHAR)seed,seedsize, 0);
    BCryptFinishHash(hash, hashva.data(), hash1, 0);
    BCryptDestroyHash(hash);
    SecureZeroMemory((PVOID)seed, seedsize);
    for (int i = 1; i < 808; i++) {
        BCryptCreateHash(alg, &hash, hashex.data(), newhash, NULL, 0, 0);
        BCryptHashData(hash, hashva.data(), (ULONG)hashva.size(), 0);
        BCryptFinishHash(hash, nexthash.data(), hash1, 0);
        BCryptDestroyHash(hash);
        SecureZeroMemory(hashva.data(), hashva.size());
        hashva = nexthash;
        SecureZeroMemory(nexthash.data(), nexthash.size());
    }
    key = hashva;
    BCryptCloseAlgorithmProvider(alg, 0);
    SecureZeroMemory(hashex.data(), hashex.size());
    hashex.clear();
}
//use to rolling key + key chain + key stretching 
// you need build data variable to use
