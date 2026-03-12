from django.db import models

class UserPrediction(models.Model):
    arp_hw_size = models.FloatField()
    dns_qry_name = models.FloatField()
    dns_qry_qu = models.FloatField()
    http_response = models.FloatField()
    icmp_seq_le = models.FloatField()
    mqtt_conflag_cleansess = models.FloatField()
    mqtt_hdrflags = models.FloatField()
    mqtt_topic_len = models.FloatField()
    tcp_ack = models.FloatField()
    tcp_ack_raw = models.FloatField()
    tcp_checksum = models.FloatField()
    tcp_connection_fin = models.FloatField()
    tcp_connection_rst = models.FloatField()
    tcp_connection_synack = models.FloatField()
    tcp_len = models.FloatField()
    udp_stream = models.FloatField()
    udp_time_delta = models.FloatField()
    prediction_result = models.CharField(max_length=100)

    def __str__(self):
        return f"Prediction: {self.prediction_result}"
