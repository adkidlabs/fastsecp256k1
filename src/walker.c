#include "walker.h"
#include "ecmult.h"
#include <stdlib.h>
#include <pthread.h>

#define CHUNK_SIZE 16384

static inline __attribute__((always_inline)) void walker_mixed_add_raw(ge *r, const ge *a, const ge_affine *b) {
    if (ge_is_inf(a)) {
        fe_copy(&r->x, &b->x);
        fe_copy(&r->y, &b->y);
        fe_set_one(&r->z);
        return;
    }
    fe z1sq, z1cu, u2, s2, h, r2, h2, h3, u1h2, t1;
    fe_sqr(&z1sq, &a->z);
    fe_mul(&z1cu, &z1sq, &a->z);
    fe_mul(&u2, &b->x, &z1sq);
    fe_mul(&s2, &b->y, &z1cu);
    fe_sub(&h, &u2, &a->x);
    fe_sub(&r2, &s2, &a->y);
    fe_sqr(&h2, &h);
    fe_mul(&h3, &h2, &h);
    fe_mul(&u1h2, &a->x, &h2);
    fe_add(&t1, &u1h2, &u1h2);
    fe_sqr(&r->x, &r2);
    fe_sub(&r->x, &r->x, &h3);
    fe_sub(&r->x, &r->x, &t1);
    fe_sub(&t1, &u1h2, &r->x);
    fe_mul(&t1, &r2, &t1);
    fe_mul(&r->y, &a->y, &h3);
    fe_sub(&r->y, &t1, &r->y);
    fe_mul(&r->z, &a->z, &h);
}

void walker_walk(ge *points, const scalar *start, int count) {
    if (count <= 0) return;

    ecmult_gen(&points[0], start);

    if (count >= 2) {
        ge_mixed_add(&points[1], &points[0], &ge_g);
        for (int i = 2; i < count; i++) {
            walker_mixed_add_raw(&points[i], &points[i - 1], &ge_g);
        }
    }
}

void walker_gen_keys(uint8_t *out, const scalar *start, int count) {
    walker_gen_keys_ex(out, start, count, 1);
}

void walker_gen_keys_ex(uint8_t *out, const scalar *start, int count, int compressed) {
    if (count <= 0) return;

    int stride = compressed ? 33 : 65;

    ge *points = (ge *)malloc(CHUNK_SIZE * sizeof(ge));
    ge_affine *affine = (ge_affine *)malloc(CHUNK_SIZE * sizeof(ge_affine));

    int pos = 0;
    ge carry;
    int have_carry = 0;

    while (pos < count) {
        int todo = count - pos;
        if (todo > CHUNK_SIZE) todo = CHUNK_SIZE;

        if (!have_carry) {
            ecmult_gen(&points[0], start);
            if (todo >= 2) {
                ge_mixed_add(&points[1], &points[0], &ge_g);
                for (int i = 2; i < todo; i++)
                    walker_mixed_add_raw(&points[i], &points[i - 1], &ge_g);
            }
        } else {
            ge_mixed_add(&points[0], &carry, &ge_g);
            for (int i = 1; i < todo; i++)
                walker_mixed_add_raw(&points[i], &points[i - 1], &ge_g);
        }

        if (pos + todo < count) {
            fe_copy(&carry.x, &points[todo - 1].x);
            fe_copy(&carry.y, &points[todo - 1].y);
            fe_copy(&carry.z, &points[todo - 1].z);
            have_carry = 1;
        }

        ge_batch_to_affine(affine, points, todo);

        if (compressed) {
            for (int i = 0; i < todo; i++)
                ge_serialize_compressed(out + (pos + i) * stride, &affine[i]);
        } else {
            for (int i = 0; i < todo; i++)
                ge_serialize_uncompressed(out + (pos + i) * stride, &affine[i]);
        }

        pos += todo;
    }

    free(points);
    free(affine);
}

typedef struct {
    uint8_t *out;
    scalar start;
    int count;
    int compressed;
} mt_worker_arg;

static void *mt_worker(void *arg) {
    mt_worker_arg *a = (mt_worker_arg *)arg;
    walker_gen_keys_ex(a->out, &a->start, a->count, a->compressed);
    return NULL;
}

static void gen_keys_mt_ex(uint8_t *out, const scalar *start, int count, int num_threads, int compressed) {
    if (num_threads <= 1 || count < 256) {
        walker_gen_keys_ex(out, start, count, compressed);
        return;
    }

    int stride = compressed ? 33 : 65;

    int min_per_thread = 256;
    if (count < num_threads * min_per_thread)
        num_threads = count / min_per_thread;
    if (num_threads < 1) num_threads = 1;

    int base = count / num_threads;
    int rem = count % num_threads;

    pthread_t *threads = (pthread_t *)malloc(num_threads * sizeof(pthread_t));
    mt_worker_arg *args = (mt_worker_arg *)malloc(num_threads * sizeof(mt_worker_arg));

    int pos = 0;
    for (int i = 0; i < num_threads; i++) {
        int cnt = base + (i < rem ? 1 : 0);
        args[i].out = out + pos * stride;
        args[i].count = cnt;
        args[i].compressed = compressed;
        scalar_add_int(&args[i].start, start, pos);
        pthread_create(&threads[i], NULL, mt_worker, &args[i]);
        pos += cnt;
    }

    for (int i = 0; i < num_threads; i++)
        pthread_join(threads[i], NULL);

    free(threads);
    free(args);
}

void walker_gen_keys_mt(uint8_t *out, const scalar *start, int count, int num_threads) {
    gen_keys_mt_ex(out, start, count, num_threads, 1);
}

void walker_gen_keys_mt_ex(uint8_t *out, const scalar *start, int count, int num_threads, int compressed) {
    gen_keys_mt_ex(out, start, count, num_threads, compressed);
}
