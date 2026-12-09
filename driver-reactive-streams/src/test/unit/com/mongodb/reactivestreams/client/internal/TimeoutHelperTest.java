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

import com.mongodb.reactivestreams.client.MongoCollection;
import com.mongodb.reactivestreams.client.MongoDatabase;
import org.bson.Document;
import org.junit.jupiter.api.Test;

import static com.mongodb.internal.mockito.MongoMockito.mock;
import static com.mongodb.reactivestreams.client.internal.TimeoutHelper.collectionWithTimeout;
import static com.mongodb.reactivestreams.client.internal.TimeoutHelper.collectionWithTimeoutDeferred;
import static com.mongodb.reactivestreams.client.internal.TimeoutHelper.collectionWithTimeoutMono;
import static com.mongodb.reactivestreams.client.internal.TimeoutHelper.databaseWithTimeout;
import static com.mongodb.reactivestreams.client.internal.TimeoutHelper.databaseWithTimeoutDeferred;
import static org.junit.jupiter.api.Assertions.assertEquals;

@SuppressWarnings("unchecked")
class TimeoutHelperTest {

    private static final String TIMEOUT_ERROR_MESSAGE = "message";

    @Test
    void shouldNotSetRemainingTimeoutOnCollectionWhenTimeoutIsNull() {
        //given
        MongoCollection<Document> collection = mock(MongoCollection.class);

        //when
        MongoCollection<Document> result = collectionWithTimeout(collection, null);
        MongoCollection<Document> monoResult = collectionWithTimeoutMono(collection, null).block();
        MongoCollection<Document> monoResultDeferred = collectionWithTimeoutDeferred(collection, null).block();

        //then
        assertEquals(collection, result);
        assertEquals(collection, monoResult);
        assertEquals(collection, monoResultDeferred);
    }

    @Test
    void shouldNotSetRemainingTimeoutDatabaseWhenTimeoutIsNull() {
        //given
        MongoDatabase database = mock(MongoDatabase.class);

        //when
        MongoDatabase result = databaseWithTimeout(database, TIMEOUT_ERROR_MESSAGE, null);
        MongoDatabase monoResultDeferred = databaseWithTimeoutDeferred(database, TIMEOUT_ERROR_MESSAGE, null).block();

        //then
        assertEquals(database, result);
        assertEquals(database, monoResultDeferred);
    }
}
