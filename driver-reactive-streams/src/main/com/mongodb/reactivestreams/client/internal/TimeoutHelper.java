/*
 * Copyright 2008-present MongoDB, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.mongodb.reactivestreams.client.internal;

import com.mongodb.MongoOperationTimeoutException;
import com.mongodb.reactivestreams.client.MongoCollection;
import com.mongodb.reactivestreams.client.MongoDatabase;
import reactor.core.publisher.Mono;

/**
 * <p>This class is not part of the public API and may be removed or changed at any time</p>
 */
public final class TimeoutHelper {
    private TimeoutHelper() {
        //NOP
    }

    public static <T> Mono<MongoCollection<T>> collectionWithTimeoutMono(final MongoCollection<T> collection,
                                                                         final String message) {
        try {
            return Mono.just(collection);
        } catch (MongoOperationTimeoutException e) {
            return Mono.error(e);
        }
    }

    public static <T> Mono<MongoCollection<T>> collectionWithTimeoutDeferred(final MongoCollection<T> collection,
                                                                             final String message) {
        return Mono.defer(() -> collectionWithTimeoutMono(collection, message));
    }

    private static Mono<MongoDatabase> databaseWithTimeoutMono(final MongoDatabase database,
                                                               final String message) {
        try {
            return Mono.just(database);
        } catch (MongoOperationTimeoutException e) {
            return Mono.error(e);
        }
    }

    public static Mono<MongoDatabase> databaseWithTimeoutDeferred(final MongoDatabase database,
                                                                  final String message) {
        return Mono.defer(() -> databaseWithTimeoutMono(database, message));
    }
}
