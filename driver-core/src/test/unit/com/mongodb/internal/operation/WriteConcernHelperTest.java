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

package com.mongodb.internal.operation;

import com.mongodb.MongoWriteConcernException;
import com.mongodb.ServerAddress;
import com.mongodb.bulk.WriteConcernError;
import org.bson.BsonDocument;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WriteConcernHelperTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "{code: 79, codeName: 'UnknownReplWriteConcern'}",
            "{code: 79, codeName: 'UnknownReplWriteConcern', errmsg: null}"})
    void shouldCreateWriteConcernErrorWhenErrmsgIsMissingOrNull(final String writeConcernErrorJson) {
        BsonDocument writeConcernErrorDocument = BsonDocument.parse(writeConcernErrorJson);

        WriteConcernError writeConcernError = WriteConcernHelper.createWriteConcernError(writeConcernErrorDocument);

        assertEquals(79, writeConcernError.getCode());
        assertEquals("UnknownReplWriteConcern", writeConcernError.getCodeName());
        assertEquals("", writeConcernError.getMessage());
        assertTrue(writeConcernError.getDetails().isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{ok: 1, n: 1, writeConcernError: {code: 79, codeName: 'UnknownReplWriteConcern'}}",
            "{ok: 1, n: 1, writeConcernError: {code: 79, codeName: 'UnknownReplWriteConcern', errmsg: null}}"})
    void shouldCreateWriteConcernExceptionWhenErrmsgIsMissingOrNull(final String resultJson) {
        BsonDocument result = BsonDocument.parse(resultJson);

        MongoWriteConcernException exception = WriteConcernHelper.createWriteConcernException(result, new ServerAddress());

        assertEquals(79, exception.getCode());
        assertEquals(79, exception.getWriteConcernError().getCode());
        assertEquals("UnknownReplWriteConcern", exception.getWriteConcernError().getCodeName());
        assertEquals("", exception.getWriteConcernError().getMessage());
        assertTrue(exception.getWriteConcernError().getDetails().isEmpty());
        assertTrue(exception.getErrorLabels().isEmpty());
    }
}
