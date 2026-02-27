#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <omp.h>
#include <stdint.h>

#define BUFFER_SIZE (1 * 1024)

typedef struct {
    uint8_t data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} SHA256_CTX;

#define ROTLEFT(a,b) (((a) << (b)) | ((a) >> (32-(b))))
#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

static const uint32_t k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];
    for (i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = (data[j] << 24) | (data[j + 1] << 16) | (data[j + 2] << 8) | (data[j + 3]);
    for (; i < 64; ++i)
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (i = 0; i < 64; ++i) {
        t1 = h + EP1(e) + CH(e, f, g) + k[i] + m[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void sha256_init(SHA256_CTX *ctx) {
    ctx->datalen = 0; ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85; ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c; ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, uint8_t hash[]) {
    uint32_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += ctx->datalen * 8;
    ctx->data[63] = ctx->bitlen;
    ctx->data[62] = ctx->bitlen >> 8;
    ctx->data[61] = ctx->bitlen >> 16;
    ctx->data[60] = ctx->bitlen >> 24;
    ctx->data[59] = ctx->bitlen >> 32;
    ctx->data[58] = ctx->bitlen >> 40;
    ctx->data[57] = ctx->bitlen >> 48;
    ctx->data[56] = ctx->bitlen >> 56;
    sha256_transform(ctx, ctx->data);
    for (i = 0; i < 4; ++i) {
        hash[i]      = (ctx->state[0] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 4]  = (ctx->state[1] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 8]  = (ctx->state[2] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 12] = (ctx->state[3] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 16] = (ctx->state[4] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 20] = (ctx->state[5] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 24] = (ctx->state[6] >> (24 - i * 8)) & 0x000000ff;
        hash[i + 28] = (ctx->state[7] >> (24 - i * 8)) & 0x000000ff;
    }
}

void print_hash(const char* label, uint8_t hash[]) {
    printf("%s: ", label);
    for(int i = 0; i < 32; i++) printf("%02x", hash[i]);
    printf("\n");
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        printf("Uzycie: %s <input_file> <key> <output_file>\n", argv[0]);
        return 1;
    }

    char *input_path = argv[1];
    char *key_str = argv[2];
    char *output_path = argv[3];
    
    size_t key_len = strlen(key_str);
    if (key_len == 0) { printf("Error: Pusty klucz!\n"); return 1; }

    FILE *fin = fopen(input_path, "rb");
    if (!fin) { perror("Nie mozna otworzyc pliku wejsciowego"); return 1; }

    FILE *fout = fopen(output_path, "wb");
    if (!fout) { perror("Nie mozna otworzyc pliku wyjsciowego"); fclose(fin); return 1; }

    #if defined(_WIN32)
    _fseeki64(fin, 0, SEEK_END);
    long long filesize = _ftelli64(fin);
    _fseeki64(fin, 0, SEEK_SET);
    #else
    fseeko(fin, 0, SEEK_END);
    long long filesize = ftello(fin);
    fseeko(fin, 0, SEEK_SET);
    #endif

    uint8_t *buffer = (uint8_t*)malloc(BUFFER_SIZE);
    if (!buffer) { printf("Blad alokacji pamieci!\n"); return 1; }

    SHA256_CTX ctx_in, ctx_out;
    sha256_init(&ctx_in);
    sha256_init(&ctx_out);

    printf("OpenMP XOR Tool\n");
    printf("Procesorow logicznych (OpenMP): %d\n", omp_get_max_threads());
    printf("Przetwarzanie: %s -> %s\n", input_path, output_path);
    printf("Rozmiar bloku: %.2f MB\n", (double)BUFFER_SIZE / (1024*1024));
    
    double start_time = omp_get_wtime();
    long long total_read = 0;
    size_t bytes_read;

    // --- GŁÓWNA PĘTLA PRZETWARZANIA ---
    while ((bytes_read = fread(buffer, 1, BUFFER_SIZE, fin)) > 0) {
        
        // 1. Aktualizacja SHA Input (szeregowo - SHA nie da się łatwo zrównoleglić na jednym bloku)
        sha256_update(&ctx_in, buffer, bytes_read);

        // 2. XOR - TU DZIAŁA OPENMP
        // #pragma omp parallel for sprawia, że pętla for jest dzielona na wątki
        // Każdy wątek bierze kawałek bufora.
        #pragma omp parallel for default(none) shared(buffer, bytes_read, key_str, key_len, total_read)
        for (size_t i = 0; i < bytes_read; i++) {
            size_t global_idx = total_read + i;
            buffer[i] ^= key_str[global_idx % key_len];
        }

        // 3. Zapis i SHA Output
        fwrite(buffer, 1, bytes_read, fout);
        sha256_update(&ctx_out, buffer, bytes_read);

        total_read += bytes_read;

        // Prosty pasek postępu w tej samej linii
        if (filesize > 0) {
            printf("\rPostep: %.1f%% (%.2f MB)", 
                   (double)total_read / filesize * 100.0, 
                   (double)total_read / (1024.0*1024.0));
            fflush(stdout);
        }
    }

    double end_time = omp_get_wtime();
    double elapsed = end_time - start_time;

    printf("\n\nZakonczono w %.3f s\n", elapsed);
    printf("Przepustowosc: %.2f MB/s\n", (filesize / (1024.0*1024.0)) / elapsed);

    uint8_t hash_in[32], hash_out[32];
    sha256_final(&ctx_in, hash_in);
    sha256_final(&ctx_out, hash_out);

    print_hash("SHA256 Input ", hash_in);
    print_hash("SHA256 Output", hash_out);

    free(buffer);
    fclose(fin);
    fclose(fout);
    return 0;
}