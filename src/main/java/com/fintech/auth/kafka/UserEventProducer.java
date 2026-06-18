package com.fintech.auth.kafka;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

@Component
public class UserEventProducer {

    private static final Logger log = LoggerFactory.getLogger(UserEventProducer.class);

    private final KafkaTemplate<String, UserEvent> kafkaTemplate;
    private final String topic;

    public UserEventProducer(
            KafkaTemplate<String, UserEvent> kafkaTemplate,
            @Value("${app.kafka.topic.user-events}") String topic) {
        this.kafkaTemplate = kafkaTemplate;
        this.topic = topic;
    }

    public void publish(UserEvent event) {
        // Key by userId so all events for the same user land on the same
        // partition, preserving per-user ordering for consumers.
        kafkaTemplate.send(topic, event.userId().toString(), event)
                .whenComplete((result, ex) -> {
                    if (ex != null) {
                        log.error("Failed to publish UserEvent [{}] for user {}: {}",
                                event.eventType(), event.userId(), ex.getMessage(), ex);
                    } else {
                        log.info("Published UserEvent [{}] for user {} to partition {}",
                                event.eventType(), event.userId(),
                                result.getRecordMetadata().partition());
                    }
                });
    }
}
