#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <pthread.h>

#include "hash_functions.h"

#define WORKER_COUNT 4
#define QUEUE_CAPACITY 64

int compare_hashes(unsigned char *a, unsigned char *b, int n) {
    for (int i = 0; i < n; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

typedef struct {
    int index;
    unsigned char *data;
} Job;

typedef struct {
    Job *items;
    int capacity;
    int head;
    int tail;
    int count;
    int done;

    pthread_mutex_t mutex;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
} JobQueue;

typedef struct {
    JobQueue *queue;
    unsigned char **hashes;
    int chunk_size;
} WorkerArgs;

typedef struct HashNode {
    unsigned long long key;
    int index;
    struct HashNode *next;
} HashNode;

static void queue_init(JobQueue *q, int capacity) {
    q->items = (Job *) malloc((size_t)capacity * sizeof(Job));
    assert(q->items != NULL);

    q->capacity = capacity;
    q->head = 0;
    q->tail = 0;
    q->count = 0;
    q->done = 0;

    assert(pthread_mutex_init(&q->mutex, NULL) == 0);
    assert(pthread_cond_init(&q->not_empty, NULL) == 0);
    assert(pthread_cond_init(&q->not_full, NULL) == 0);
}

static void queue_destroy(JobQueue *q) {
    pthread_cond_destroy(&q->not_empty);
    pthread_cond_destroy(&q->not_full);
    pthread_mutex_destroy(&q->mutex);
    free(q->items);
}

static void queue_push(JobQueue *q, Job job) {
    pthread_mutex_lock(&q->mutex);

    while (q->count == q->capacity)
        pthread_cond_wait(&q->not_full, &q->mutex);

    q->items[q->tail] = job;
    q->tail = (q->tail + 1) % q->capacity;
    q->count++;

    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->mutex);
}

static int queue_pop(JobQueue *q, Job *job) {
    pthread_mutex_lock(&q->mutex);

    while (q->count == 0 && !q->done)
        pthread_cond_wait(&q->not_empty, &q->mutex);

    if (q->count == 0 && q->done) {
        pthread_mutex_unlock(&q->mutex);
        return 0;
    }

    *job = q->items[q->head];
    q->head = (q->head + 1) % q->capacity;
    q->count--;

    pthread_cond_signal(&q->not_full);
    pthread_mutex_unlock(&q->mutex);
    return 1;
}

static void queue_finish(JobQueue *q) {
    pthread_mutex_lock(&q->mutex);
    q->done = 1;
    pthread_cond_broadcast(&q->not_empty);
    pthread_mutex_unlock(&q->mutex);
}

static void *worker_main(void *arg) {
    WorkerArgs *wa = (WorkerArgs *)arg;
    Job job;

    while (queue_pop(wa->queue, &job)) {
        wa->hashes[job.index] = calculate_sha512(job.data, (unsigned int)wa->chunk_size);
        free(job.data);
    }

    return NULL;
}

static unsigned long long fingerprint_hash(const unsigned char *digest, int n) {
    unsigned long long h = 1469598103934665603ULL;
    for (int i = 0; i < n; i++) {
        h ^= (unsigned long long)digest[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static size_t next_pow2(size_t x) {
    size_t p = 1;
    while (p < x)
        p <<= 1;
    return p;
}

// Function name: dedupe
// Description:   Computes a hash for each chunk of the input file, and the obtained hashes
//                to each other to determine the number of unique chunks in the file
void dedupe(char *filename, int chunk_size, char *output) {
    FILE *fp = fopen(filename, "r");
    assert(fp != NULL);

    assert(fseek(fp, 0, SEEK_END) == 0);
    long file_size = ftell(fp);
    assert(file_size >= 0);
    rewind(fp);

    int n_hashes = (int)(file_size / chunk_size);
    int hash_size = size_sha512();

    unsigned char **hashes = NULL;
    if (n_hashes > 0) {
        hashes = (unsigned char **)malloc((size_t)n_hashes * sizeof(unsigned char *));
        assert(hashes != NULL);
    }

    JobQueue queue;
    queue_init(&queue, QUEUE_CAPACITY);

    pthread_t workers[WORKER_COUNT];
    WorkerArgs args;
    args.queue = &queue;
    args.hashes = hashes;
    args.chunk_size = chunk_size;

    for (int i = 0; i < WORKER_COUNT; i++)
        assert(pthread_create(&workers[i], NULL, worker_main, &args) == 0);

    for (int i = 0; i < n_hashes; i++) {
        unsigned char *chunk_copy = (unsigned char *)malloc((size_t)chunk_size);
        assert(chunk_copy != NULL);

        size_t bytes = fread(chunk_copy, sizeof(char), (size_t)chunk_size, fp);
        assert(bytes == (size_t)chunk_size);

        Job job;
        job.index = i;
        job.data = chunk_copy;
        queue_push(&queue, job);
    }

    fclose(fp);
    queue_finish(&queue);

    for (int i = 0; i < WORKER_COUNT; i++)
        assert(pthread_join(workers[i], NULL) == 0);

    queue_destroy(&queue);

    int *mask = (int *)calloc((size_t)(n_hashes > 0 ? n_hashes : 1), sizeof(int));
    assert(mask != NULL);

    size_t table_size = next_pow2((size_t)(n_hashes > 0 ? 2 * n_hashes : 1));
    HashNode **table = (HashNode **)calloc(table_size, sizeof(HashNode *));
    assert(table != NULL);

    for (int i = 0; i < n_hashes; i++) {
        unsigned long long key = fingerprint_hash(hashes[i], hash_size);
        size_t bucket = (size_t)(key & (table_size - 1));

        HashNode *node = table[bucket];
        int duplicate = 0;

        while (node != NULL) {
            if (node->key == key && compare_hashes(hashes[node->index], hashes[i], hash_size)) {
                duplicate = 1;
                break;
            }
            node = node->next;
        }

        mask[i] = duplicate;

        if (!duplicate) {
            HashNode *new_node = (HashNode *)malloc(sizeof(HashNode));
            assert(new_node != NULL);
            new_node->key = key;
            new_node->index = i;
            new_node->next = table[bucket];
            table[bucket] = new_node;
        }
    }

    fp = fopen(output, "w");
    assert(fp != NULL);

    for (int i = 0; i < n_hashes; i++)
        fprintf(fp, "%d", mask[i]);
    fprintf(fp, "\n");

    fclose(fp);

    for (size_t i = 0; i < table_size; i++) {
        HashNode *node = table[i];
        while (node != NULL) {
            HashNode *next = node->next;
            free(node);
            node = next;
        }
    }

    free(table);
    free(mask);

    for (int i = 0; i < n_hashes; i++)
        free(hashes[i]);
    free(hashes);
}